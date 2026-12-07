# -*- coding: utf-8 -*-
"""
Собирает воркфлоу n8n «Конвейер разведки» в recon-pipeline.json.
Код узлов лежит здесь, а не правится руками в JSON, чтобы любую версию можно было
пересобрать и сравнить.  Импорт: recon-service\\pipeline.py import

Цепочка (каждый узел = один шаг, все внешние вызовы идут узлами HTTP Request):
  Webhook / Manual → Параметры → Белый список (GET /targets) → Гейт
  → DNS-запросы → DoH → Разбор DNS
  → CT-запросы → crt.sh → Разбор CT
  → IP для InternetDB → InternetDB → Разбор InternetDB
  → CVE пассив (POST /cve по CPE из InternetDB)
  → Активный этап? ─да→ nmap (POST /scan) → CVE по nmap (POST /cve) ┐
                   └нет──────────────────────────────────────────────┴→ Собрать факты
  → Промпт → LLM (Ollama, локально) → Черновик .md → Сохранить (POST /report)
  → Telegram (POST /notify) → Итог (ответ вебхука)
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "recon-pipeline.json")

RECON = "http://127.0.0.1:8799"
OLLAMA = "http://127.0.0.1:11434"
DEFAULT_MODEL = "qwen2.5:7b-instruct"

nodes = []
connections = {}
_x = [0]


def node(name, ntype, version, params, **extra):
    _x[0] += 220
    n = {"parameters": params, "id": "n%02d" % (len(nodes) + 1), "name": name,
         "type": ntype, "typeVersion": version, "position": [_x[0], extra.pop("y", 300)]}
    n.update(extra)
    nodes.append(n)
    return name


def code(name, js, **extra):
    return node(name, "n8n-nodes-base.code", 2, {"jsCode": js.strip()}, **extra)


def http(name, method, url, body=None, timeout_ms=30000, text=False, **extra):
    resp = {"neverError": True, "fullResponse": True}
    if text:
        resp["responseFormat"] = "text"
    p = {"method": method, "url": url,
         "options": {"timeout": timeout_ms, "response": {"response": resp}}}
    if body is not None:
        p.update({"sendBody": True, "specifyBody": "json", "jsonBody": body})
    return node(name, "n8n-nodes-base.httpRequest", 4.2, p, **extra)


def link(a, b, out_index=0):
    outs = connections.setdefault(a, {"main": []})["main"]
    while len(outs) <= out_index:
        outs.append([])
    outs[out_index].append({"node": b, "type": "main", "index": 0})


def chain(*names):
    for a, b in zip(names, names[1:]):
        link(a, b)


# --- Запуск --------------------------------------------------------------------
wh = node("Webhook", "n8n-nodes-base.webhook", 2,
          {"httpMethod": "POST", "path": "recon", "responseMode": "lastNode",
           "responseData": "firstEntryJson", "options": {}},
          webhookId="7d1f2c0e-5e1a-4c2b-9f3a-2d6b8e1c0119", y=200)
_x[0] -= 220
mt = node("Запуск вручную", "n8n-nodes-base.manualTrigger", 1, {}, y=420)

params = code("Параметры", r"""
// Вход: тело вебхука {target, active, model} или пустой ручной запуск.
const src = ($json.body && typeof $json.body === 'object') ? $json.body : $json;
const target = String(src.target || 'scanme.nmap.org').trim().toLowerCase();
const active = src.active === true || src.active === 'true' || src.active === 1;
const model = String(src.model || '%s');
return [{ json: { target, active, model, started_at: new Date().toISOString() } }];
""" % DEFAULT_MODEL)
link(wh, params)
link(mt, params)

wl = http("Белый список", "GET", RECON + "/targets", timeout_ms=5000)
gate = code("Гейт", r"""
// Белый список живёт в одном месте: recon-service/config.json -> allowed_targets.
// Пассивные запросы тоже идут только по целям оттуда.
const p = $('Параметры').first().json;
const allowed = ($json.body && $json.body.allowed_targets) || [];
if (!allowed.includes(p.target)) {
  throw new Error('Цель ' + p.target + ' не в белом списке recon-service: ' + JSON.stringify(allowed));
}
return [{ json: { ...p, allowed_targets: allowed } }];
""")
chain(params, wl, gate)

# --- DNS через DoH -------------------------------------------------------------
dnsq = code("DNS-запросы", r"""
const t = $json.target;
return ['A', 'AAAA', 'MX', 'NS', 'TXT'].map(type => ({ json: { name: t, type } }));
""")
doh = http("DoH", "GET", "={{ 'https://dns.google/resolve?name=' + encodeURIComponent($json.name) + '&type=' + $json.type }}",
           timeout_ms=15000)
dnsp = code("Разбор DNS", r"""
const reqs = $('DNS-запросы').all().map(i => i.json);
const codes = { 1: 'A', 28: 'AAAA', 15: 'MX', 2: 'NS', 16: 'TXT', 5: 'CNAME' };
const dns = { A: [], AAAA: [], MX: [], NS: [], TXT: [], CNAME: [] };
const errors = [];
$input.all().forEach((it, i) => {
  const r = it.json;
  if (r.statusCode !== 200) { errors.push(reqs[i].type + ': HTTP ' + r.statusCode); return; }
  for (const a of (r.body.Answer || [])) {
    const k = codes[a.type];
    if (k && !dns[k].includes(a.data)) dns[k].push(a.data);
  }
});
if (!dns.A.length && !dns.AAAA.length) throw new Error('Цель не резолвится (нет A/AAAA): ' + errors.join('; '));
return [{ json: { dns, dns_errors: errors } }];
""")
chain(gate, dnsq, doh, dnsp)

# --- Сертификаты: crt.sh -------------------------------------------------------
ctq = code("CT-запросы", r"""
const t = $('Гейт').first().json.target;
return [t, '%.' + t].map(q => ({ json: { q } }));
""")
crt = http("crt.sh", "GET", "={{ 'https://crt.sh/?q=' + encodeURIComponent($json.q) + '&output=json' }}",
           timeout_ms=60000, text=True)
ctp = code("Разбор CT", r"""
// crt.sh на точное имя без сертификатов отвечает 404 — это «0 сертификатов», не ошибка.
const names = new Set(), issuers = new Set();
const status = [];
let certs = 0;
for (const it of $input.all()) {
  const r = it.json;
  status.push(r.statusCode);
  if (r.statusCode !== 200) continue;
  let rows = [];
  try { rows = JSON.parse(r.body || '[]'); } catch (e) { continue; }
  certs += rows.length;
  for (const c of rows) {
    String(c.name_value || '').split('\n').forEach(n => n && names.add(n.trim().toLowerCase()));
    if (c.issuer_name) issuers.add(String(c.issuer_name));
  }
}
const ok = status.every(s => s === 200 || s === 404);
return [{ json: { ct: { ok, http_status: status, certs, names: [...names].sort(), issuers: [...issuers] } } }];
""")
chain(dnsp, ctq, crt, ctp)

# --- Shodan InternetDB (без ключа) ---------------------------------------------
ipq = code("IP для InternetDB", r"""
// InternetDB знает только IPv4. Это база Shodan: к самой цели запрос не идёт.
return $('Разбор DNS').first().json.dns.A.map(ip => ({ json: { ip } }));
""")
idb = http("InternetDB", "GET", "={{ 'https://internetdb.shodan.io/' + $json.ip }}", timeout_ms=15000)
idbp = code("Разбор InternetDB", r"""
const ips = $('IP для InternetDB').all().map(i => i.json.ip);
const hosts = $input.all().map((it, i) => {
  const r = it.json, b = r.body || {};
  if (r.statusCode !== 200) return { ip: ips[i], status: r.statusCode, note: b.detail || 'нет данных' };
  return { ip: b.ip, status: 200, ports: b.ports || [], hostnames: b.hostnames || [], cpes: b.cpes || [],
           tags: b.tags || [], vulns: b.vulns || [] };
});
const cpes = [...new Set(hosts.flatMap(h => h.cpes || []))];
return [{ json: { internetdb: hosts, cpes } }];
""")
chain(ctp, ipq, idb, idbp)

# --- CVE по CPE (пассив) -------------------------------------------------------
cvep = http("CVE пассив", "POST", RECON + "/cve",
            body="={{ JSON.stringify({ ports: $json.cpes.map(c => ({ state: 'open', cpe: [c] })) }) }}",
            timeout_ms=120000)
chain(idbp, cvep)

# --- Активный этап (nmap) только по флагу --------------------------------------
iff = node("Активный этап?", "n8n-nodes-base.if", 2.2, {
    "conditions": {
        "options": {"caseSensitive": True, "leftValue": "", "typeValidation": "loose", "version": 2},
        "conditions": [{
            "id": "a1c7e0f2-0000-4000-8000-000000000001",
            "leftValue": "={{ $('Гейт').first().json.active }}",
            "rightValue": "",
            "operator": {"type": "boolean", "operation": "true", "singleValue": True},
        }],
        "combinator": "and",
    },
    "options": {},
})
link(cvep, iff)
scan = http("nmap", "POST", RECON + "/scan",
            body="={{ JSON.stringify({ target: $('Гейт').first().json.target }) }}",
            timeout_ms=300000, y=180)
cvea = http("CVE по nmap", "POST", RECON + "/cve",
            body="={{ JSON.stringify({ ports: ($json.body && $json.body.ports) || [] }) }}",
            timeout_ms=120000, y=180)
link(iff, scan, 0)
link(scan, cvea)

# --- Сборка фактов -------------------------------------------------------------
facts = code("Собрать факты", r"""
const g = $('Гейт').first().json;
// Кандидатов CIRCL сверяем со списком CVE, который Shodan сам сопоставил с версией.
const idbHosts = $('Разбор InternetDB').first().json.internetdb;
const shodanVulns = new Set(idbHosts.flatMap(h => h.vulns || []).map(v => v.toUpperCase()));
const trimCve = res => {
  const b = (res && res.body) || {};
  return (b.findings || []).map(f => ({
    product: f.cpe_vendor_product || f.product, version: f.version, port: f.port, lookup: f.cve_lookup,
    filter: f.version_filter || null,
    candidates: (f.candidates || []).slice(0, 5).map(c => ({ id: c.id, cvss: c.cvss,
      match: c.version_match, in_shodan: shodanVulns.has(String(c.id).toUpperCase()),
      summary: String(c.summary || '').slice(0, 120) })),
  }));
};
const out = {
  target: g.target, mode: g.active ? 'пассив + nmap' : 'пассив', model: g.model, started_at: g.started_at,
  whitelist: g.allowed_targets,
  dns: $('Разбор DNS').first().json.dns,
  ct: $('Разбор CT').first().json.ct,
  internetdb: idbHosts,
  cve_passive: trimCve($('CVE пассив').first().json),
  nmap: null, cve_active: null,
};
if ($('nmap').isExecuted) {
  const s = $('nmap').first().json.body || {};
  const open = (s.ports || []).filter(p => p.state === 'open')
    .map(p => ({ port: p.port, service: p.service, product: p.product, version: p.version }));
  // tcpwrapped = соединение приняли и сразу закрыли, сервис не ответил. Когда таких десятки,
  // соединения принимает посредник (VPN, межсетевой экран), а не цель: 19.11 через VPN
  // было 95 таких портов при 2 настоящих сервисах.
  const wrapped = open.filter(p => p.service === 'tcpwrapped').map(p => p.port);
  out.nmap = { http_status: $('nmap').first().json.statusCode, host_state: s.host_state,
    open_ports: open.filter(p => p.service !== 'tcpwrapped'),
    tcpwrapped_count: wrapped.length, tcpwrapped_ports: wrapped,
    middlebox_suspected: wrapped.length >= 10,
    command: s.command, returncode: s.nmap_returncode, error: s.error };
  out.cve_active = trimCve($('CVE по nmap').first().json);
}
return [{ json: out }];
""")
link(iff, facts, 1)
link(cvea, facts)

prompt = code("Промпт", r"""
const f = $json;
const system = [
  'Отвечай только на русском языке.',
  'Ты аналитик разведки в учебном пентесте. Цель разрешена владельцем (белый список).',
  'На вход — JSON с фактами из DNS, crt.sh, Shodan InternetDB, базы CVE CIRCL и, если был, nmap.',
  'Напиши по-русски черновик раздела «Анализ» для отчёта, разделы:',
  '1) Поверхность: какие порты и сервисы, откуда известно (InternetDB = пассивно, nmap = активно), совпадают ли.',
  '2) Версии и CVE: какие версии ПО видны. CVE из CIRCL — кандидаты, НЕ подтверждённые уязвимости. match=affected — версия попала в диапазон из записи CVE, unknown — диапазона нет; in_shodan=true — Shodan тоже связал эту CVE с хостом.',
  '3) Расхождения и пробелы данных.',
  '4) 3–5 следующих ручных шагов для человека снаружи, без доступа к серверу (активные — только как рекомендация).',
  'Пиши кратко, списками, весь ответ не длиннее 350 слов. Списки CVE уже есть в отчёте — не переписывай их, назови не больше двух самых важных на продукт и почему.',
  'Опирайся только на JSON. Не выдумывай версий, портов, CVE и чисел; не называй «последние версии» ПО — их нет в данных. Чего нет в данных — так и пиши.',
  'Если nmap.middlebox_suspected=true: tcpwrapped-порты, скорее всего, принимает посредник на пути (VPN, межсетевой экран), а не цель — скажи об этом в разделе 3.',
].join('\n');
// Полный список CVE от Shodan в модель не отдаём (сотни id = тысячи токенов) — только число.
const slim = { ...f, internetdb: f.internetdb.map(h => ({ ...h, vulns: undefined, vulns_count: (h.vulns || []).length })) };
const nl = String.fromCharCode(10);
if (slim.nmap) slim.nmap = { ...slim.nmap, tcpwrapped_ports: undefined };
// Описания CVE, которые уже есть в пассивной части, второй раз не отправляем.
const seen = new Set((f.cve_passive || []).flatMap(s => s.candidates.map(c => c.id)));
if (slim.cve_active) slim.cve_active = slim.cve_active.map(s => ({ ...s,
  candidates: s.candidates.map(c => seen.has(c.id) ? { id: c.id, see: 'cve_passive' } : c) }));
const user = 'Факты (JSON):' + nl + JSON.stringify(slim) + nl + nl + 'Ответь по-русски, разделами 1–4.';
// Ollama молча обрезает запрос длиннее окна (num_ctx) — с начала, вместе с инструкцией.
// Оценку длины передаём дальше, чтобы черновик предупредил об обрезке (19.11: 3,3k токенов → дошло 2k).
const approx_tokens = Math.round((system.length + user.length) / 2.6);
return [{ json: { system, user, approx_tokens } }];
""")
llm = http("LLM", "POST", OLLAMA + "/api/chat",
           body="={{ JSON.stringify({ model: $('Гейт').first().json.model, stream: false, keep_alive: '60m', "
                "options: { num_ctx: 4096, num_predict: 1000, num_gpu: 22, temperature: 0.2 }, "
                "messages: [ { role: 'system', content: $json.system }, { role: 'user', content: $json.user } ] }) }}",
           timeout_ms=900000)
chain(facts, prompt, llm)

draft = code("Черновик", r"""
const f = $('Собрать факты').first().json;
const r = $json.body || {};
const approx = $('Промпт').first().json.approx_tokens;
const cut = (r.done_reason === 'length' ? '\n\n_[ответ модели обрезан лимитом токенов]_' : '') +
  (r.prompt_eval_count && r.prompt_eval_count < approx * 0.7
    ? '\n\n_[модель получила ' + r.prompt_eval_count + ' токенов из ~' + approx + ': запрос обрезан окном num_ctx, анализ ненадёжен]_' : '');
const analysis = (r.message && r.message.content) ? r.message.content + cut
  : '_LLM не ответила (HTTP ' + $json.statusCode + '): ' + JSON.stringify(r).slice(0, 300) + '_';
const L = [];
const list = a => (a && a.length) ? a.join(', ') : '—';
L.push('# Черновик отчёта разведки: ' + f.target, '');
L.push('> Черновик собран автоматически конвейером n8n + recon-service. Факты ниже взяты из ответов источников без ИИ; раздел «Анализ» написала локальная модель и его нужно проверить человеку.', '');
L.push('- Время запуска: ' + new Date(f.started_at).toLocaleString('ru-RU', { timeZone: 'Europe/Moscow' }) + ' МСК');
L.push('- Режим: ' + f.mode);
L.push('- Белый список recon-service: ' + list(f.whitelist) + ' (цель в списке: да)');
L.push('- Модель анализа: ' + f.model + ' (Ollama, локально)', '');
L.push('## Факты', '', '### DNS (Google DoH)', '');
for (const k of Object.keys(f.dns)) if (f.dns[k].length) L.push('- ' + k + ': ' + f.dns[k].join(', '));
L.push('', '### Сертификаты (crt.sh)', '');
L.push(f.ct.ok ? ('- Найдено сертификатов: ' + f.ct.certs + (f.ct.names.length ? '; имена: ' + f.ct.names.join(', ') : ''))
               : ('- crt.sh не ответил как ожидалось, HTTP ' + f.ct.http_status.join('/')));
if (f.ct.issuers.length) L.push('- Издатели: ' + f.ct.issuers.join('; '));
L.push('', '### Shodan InternetDB (пассивно)', '');
for (const h of f.internetdb) {
  if (h.status !== 200) { L.push('- ' + h.ip + ': ' + h.note); continue; }
  L.push('- ' + h.ip + ': порты ' + list(h.ports) + '; имена ' + list(h.hostnames) + '; теги ' + list(h.tags));
  L.push('  - CPE: ' + list(h.cpes));
  L.push('  - CVE по версии (данные Shodan, ' + h.vulns.length + ' шт.): ' + list(h.vulns.slice(0, 20)) + (h.vulns.length > 20 ? ' …' : ''));
}
const cveBlock = (title, arr) => {
  L.push('', '### ' + title, '');
  if (!arr || !arr.length) { L.push('- нет данных'); return; }
  for (const s of arr) {
    L.push('- ' + s.product + (s.version ? ' ' + s.version : '') + (s.port ? ' (порт ' + s.port + ')' : '') + ': ' +
      (s.candidates.length ? s.candidates.map(c => c.id + ' ' + (c.cvss ?? '?') +
        (c.match === 'affected' ? ' [версия в диапазоне]' : '') + (c.in_shodan ? ' [есть у Shodan]' : '')).join(', ')
        : (s.lookup || 'нет кандидатов')));
    if (s.filter) L.push('  - в базе ' + s.filter.total_in_base + ', получено ' + s.filter.fetched + ': в диапазоне версий ' +
      s.filter.affected + ', без диапазона ' + s.filter.unknown + ', отброшено по версии ' + s.filter.not_affected);
  }
};
cveBlock('Кандидаты CVE по CPE из InternetDB (CIRCL, пассивно; не подтверждены)', f.cve_passive);
if (f.nmap) {
  L.push('', '### nmap (активно, 1 запуск)', '');
  L.push('- Команда: `' + (f.nmap.command || '?') + '`; хост: ' + (f.nmap.host_state || '?') + '; код возврата: ' + f.nmap.returncode);
  if (f.nmap.error) L.push('- Ошибка: ' + f.nmap.error);
  for (const p of f.nmap.open_ports) L.push('- ' + p.port + '/' + (p.service || '?') + ': ' + ([p.product, p.version].filter(Boolean).join(' ') || 'версия не определена'));
  if (f.nmap.tcpwrapped_count) L.push('- tcpwrapped (соединение принято и закрыто, сервис не ответил): ' + f.nmap.tcpwrapped_count + ' портов' +
    (f.nmap.middlebox_suspected ? ' — похоже, их принимает посредник на пути (VPN, межсетевой экран), а не цель; сверить с InternetDB и повторить без VPN' : '') +
    '. Порты: ' + f.nmap.tcpwrapped_ports.join(', '));
  if (!f.nmap.open_ports.length) L.push('- открытых портов не найдено');
  cveBlock('Кандидаты CVE по версиям из nmap (CIRCL; не подтверждены)', f.cve_active);
} else {
  L.push('', '### nmap', '', '- не запускался (пассивный режим)');
}
L.push('', '## Анализ (черновик ИИ)', '', analysis.trim(), '');
L.push('## Источники', '', '- dns.google (DoH), crt.sh, internetdb.shodan.io, cve.circl.lu' + (f.nmap ? ', nmap 7.92 (-sT -sV -Pn -F)' : ''));
if (r.eval_count) L.push('- LLM: ' + r.eval_count + ' токенов ответа за ' + (r.eval_duration / 1e9).toFixed(1) + ' с, загрузка модели ' + (r.load_duration / 1e9).toFixed(1) + ' с');
return [{ json: { target: f.target, markdown: L.join('\n'), facts: f } }];
""")
save = http("Сохранить", "POST", RECON + "/report",
            body="={{ JSON.stringify({ target: $json.target, markdown: $json.markdown, facts: $json.facts }) }}",
            timeout_ms=10000)
tg = http("Telegram", "POST", RECON + "/notify",
          body="={{ JSON.stringify({ text: (() => { const f = $('Собрать факты').first().json; "
               "const idb = f.internetdb.filter(h => h.status === 200); "
               "return 'Разведка ' + f.target + ' (' + f.mode + ')\\n' + "
               "'InternetDB: порты ' + (idb.flatMap(h => h.ports).join(', ') || '—') + '\\n' + "
               "(f.nmap ? 'nmap: открыто ' + f.nmap.open_ports.map(p => p.port).join(', ') + '\\n' : '') + "
               "'Черновик: ' + ($json.body && $json.body.path); })() }) }}",
          timeout_ms=30000)
final = code("Итог", r"""
const s = $('Сохранить').first().json.body || {};
const t = $json.body || {};
return [{ json: { ok: !!s.saved, report: s.path, facts: s.facts_path, telegram: t, execution_id: $execution.id } }];
""")
chain(draft, save, tg, final)
link(llm, draft)

wf = {
    "id": "reconPipeline19n",
    "name": "Конвейер разведки (белый список)",
    "nodes": nodes,
    "connections": connections,
    "settings": {"executionOrder": "v1", "saveManualExecutions": True},
    "active": False,
    "pinData": {},
}
with open(OUT, "w", encoding="utf-8") as f:
    json.dump(wf, f, ensure_ascii=False, indent=2)
print("записан", OUT, "узлов:", len(nodes))
