# -*- coding: utf-8 -*-
"""
Локальный сервис разведки для учебного пентеста.
n8n (или curl) шлёт POST /scan {"target": "<host>"} — сервис проверяет цель
по белому списку из config.json и запускает nmap, возвращая структурированный JSON.

Безопасность:
  - слушает только 127.0.0.1 (не виден из сети);
  - сканирует ТОЛЬКО цели из allowed_targets (точное совпадение);
  - цель передаётся nmap отдельным аргументом списка (shell=False) — инъекции невозможны;
  - опциональный токен (config.token) в заголовке X-Token.

Эндпоинты конвейера (n8n зовёт их узлами HTTP Request):
  POST /scan   — nmap по цели из белого списка (активный этап);
  POST /cve    — кандидаты CVE по CPE из открытой базы CIRCL (к цели не ходит);
  POST /report — сохранить черновик отчёта .md (+ факты .json) в reports_dir;
  POST /notify — короткое сообщение в Telegram, только в чат из secrets.json.

Запуск: python server.py   (или start.cmd)
"""
import datetime
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(HERE, "config.json")


def load_config():
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def parse_nmap_xml(xml_text):
    """Из XML-вывода nmap -> список портов с сервисами."""
    ports = []
    host_state = None
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return host_state, ports
    for host in root.findall("host"):
        st = host.find("status")
        if st is not None:
            host_state = st.get("state")
        ports_el = host.find("ports")
        if ports_el is None:
            continue
        for p in ports_el.findall("port"):
            state_el = p.find("state")
            svc_el = p.find("service")
            cpes = []
            if svc_el is not None:
                for c in svc_el.findall("cpe"):
                    if c.text:
                        cpes.append(c.text.strip())
            ports.append({
                "port": int(p.get("portid")),
                "protocol": p.get("protocol"),
                "state": state_el.get("state") if state_el is not None else None,
                "service": svc_el.get("name") if svc_el is not None else None,
                "product": svc_el.get("product") if svc_el is not None else None,
                "version": svc_el.get("version") if svc_el is not None else None,
                "cpe": cpes,
            })
    return host_state, ports


def run_scan(cfg, target):
    cmd = [cfg["nmap_exe"]] + list(cfg["nmap_args"]) + [target]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=int(cfg.get("timeout_sec", 240)),
    )
    host_state, ports = parse_nmap_xml(proc.stdout)
    open_ports = [p for p in ports if p.get("state") == "open"]
    return {
        "target": target,
        "host_state": host_state,
        "open_ports_count": len(open_ports),
        "ports": ports,
        "command": " ".join(cmd),
        "nmap_returncode": proc.returncode,
    }


# --- Сверка с CVE -----------------------------------------------------------
# Берём product+version (лучше — CPE, который nmap -sV кладёт сам) и спрашиваем
# публичную базу CIRCL cve-search. Это только ЧТЕНИЕ открытых данных об
# уязвимостях по имени продукта — к самой цели сервис при этом не обращается.
# Возвращаем КАНДИДАТОВ: точную применимость к конкретной версии подтверждает
# уже стадия LLM / рука аналитика. Ничего не выдаём за доказанную уязвимость.
import urllib.request  # noqa: E402  (локально, чтобы не тянуть при scan-only)
import urllib.error  # noqa: E402


def parse_cpe(cpe):
    """cpe:/a:openbsd:openssh:6.6.1p1 или cpe:2.3:a:openbsd:openssh:6.6.1p1:...
    -> (vendor, product, version|None). Иначе None."""
    if not cpe:
        return None
    s = cpe.strip()
    if s.startswith("cpe:2.3:"):
        parts = s.split(":")
        # ['cpe','2.3','a','vendor','product','version',...]
        if len(parts) >= 5:
            vendor, product = parts[3], parts[4]
            version = parts[5] if len(parts) >= 6 and parts[5] not in ("*", "-", "") else None
            return vendor.lower(), product.lower(), version
        return None
    if s.startswith("cpe:/"):
        parts = s[len("cpe:/"):].split(":")
        # ['a','vendor','product','version',...]
        if len(parts) >= 3:
            vendor, product = parts[1], parts[2]
            version = parts[3] if len(parts) >= 4 and parts[3] not in ("*", "-", "") else None
            return vendor.lower(), product.lower(), version
    return None


def _http_get_json(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": "recon-service/1.0 (learning)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
    return json.loads(raw)


def _trim_cve_record(cveid, rec):
    """Из записи CVE 5.x оставляем только нужное для отчёта."""
    meta = rec.get("cveMetadata", {}) if isinstance(rec, dict) else {}
    cna = rec.get("containers", {}).get("cna", {}) if isinstance(rec, dict) else {}
    # описание (предпочитаем en)
    desc = ""
    for d in cna.get("descriptions", []) or []:
        if d.get("lang", "").startswith("en"):
            desc = d.get("value", "")
            break
    if not desc and cna.get("descriptions"):
        desc = cna["descriptions"][0].get("value", "")
    # CVSS — ищем лучший доступный вектор. Балл может лежать в cna
    # (данные вендора) или в adp (обогащение NVD/CISA) — смотрим оба.
    score, severity, vector = None, None, None
    metric_blocks = list(cna.get("metrics", []) or [])
    for adp in rec.get("containers", {}).get("adp", []) or []:
        metric_blocks.extend(adp.get("metrics", []) or [])
    for m in metric_blocks:
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            cvss = m.get(key)
            if cvss:
                score = cvss.get("baseScore")
                severity = cvss.get("baseSeverity")
                vector = cvss.get("vectorString")
                break
        if score is not None:
            break
    return {
        "id": (meta.get("cveId") or cveid or "").upper(),
        "published": meta.get("datePublished"),
        "cvss": score,
        "severity": severity,
        "vector": vector,
        "summary": (desc or "")[:300],
    }


def _vkey(v):
    """'2.4.7' -> [(2,''),(4,''),(7,'')]; '6.6.1p1' -> [...,(1,''),(-1,'p'),(1,'')]."""
    return [(int(t), "") if t.isdigit() else (-1, t) for t in re.findall(r"\d+|[a-z]+", str(v).lower())]


def _has_digit(x):
    return bool(re.search(r"\d", x))


def _norm(x):
    return re.sub(r"[^a-z0-9]", "", str(x or "").lower())


def _same_product(aff, product):
    """Блок affected про наш продукт? Пустые vendor/product — основной блок записи.
    Чужие продукты (прошивки Siemens, пакеты дистрибутивов и т.п.) не считаем."""
    if not aff.get("vendor") and not aff.get("product"):
        return True
    want = _norm(product)
    if want and want in _norm(aff.get("product")):
        return True
    return any((":%s:" % product) in str(c).lower() for c in aff.get("cpes", []) or [])


def version_status(rec, version, product=None):
    """По полю affected записи CVE 5.x: 'affected' — версия попадает в диапазон,
    'not_affected' — диапазоны с номерами есть, но версия вне их, 'unknown' — диапазонов нет."""
    if not version:
        return "unknown"
    v = _vkey(version)
    blocks = list(rec.get("containers", {}).get("cna", {}).get("affected", []) or [])
    for adp in rec.get("containers", {}).get("adp", []) or []:
        blocks.extend(adp.get("affected", []) or [])
    usable = False
    for aff in blocks:
        if product and not _same_product(aff, product):
            continue
        for r in aff.get("versions", []) or []:
            if r.get("status") != "affected":
                continue
            lo = str(r.get("version") or "").strip().lower()
            lt, le = r.get("lessThan"), r.get("lessThanOrEqual")
            hi = str(lt if lt is not None else (le or "")).strip().lower()
            if not hi:                      # одна версия: точное совпадение
                if _has_digit(lo):
                    usable = True
                    if _vkey(lo) == v:
                        return "affected"
                continue
            if hi != "*" and not _has_digit(hi):
                continue
            usable = True
            if _has_digit(lo) and lo != "0" and v < _vkey(lo):
                continue
            if hi == "*" or (lt is not None and v < _vkey(hi)) or (lt is None and v <= _vkey(hi)):
                return "affected"
    return "not_affected" if usable else "unknown"


def cve_records(cfg, vendor, product, pages):
    """Все записи по продукту, постранично (CIRCL отдаёт до 100 на страницу)."""
    base = cfg.get("cve_api_base", "https://cve.circl.lu/api").rstrip("/")
    timeout = int(cfg.get("cve_timeout_sec", 25))
    recs, total = {}, None
    for page in range(1, pages + 1):
        url = "%s/search/%s/%s?per_page=100&page=%d" % (base, vendor, product, page)
        data = _http_get_json(url, timeout)
        total = data.get("total_count", total) if isinstance(data, dict) else total
        results = data.get("results", {}) if isinstance(data, dict) else {}
        got = 0
        for source in ("nvd", "cvelistv5"):
            for item in (results.get(source, []) if isinstance(results, dict) else []):
                cveid, rec = item if isinstance(item, (list, tuple)) and len(item) == 2 else (None, item)
                if not isinstance(rec, dict):
                    continue
                got += 1
                cid = (rec.get("cveMetadata", {}).get("cveId") or cveid or "").upper()
                if cid and cid not in recs:
                    recs[cid] = rec
        if not got or (total is not None and page * 100 >= total):
            break
    return list(recs.items()), total


def cve_candidates(cfg, records, total, version, product, limit):
    stats = {"total_in_base": total, "fetched": len(records), "affected": 0, "unknown": 0, "not_affected": 0}
    out = []
    for cid, rec in records:
        st = version_status(rec, version, product)
        stats[st] += 1
        if st == "not_affected":
            continue
        c = _trim_cve_record(cid, rec)
        c["version_match"] = st
        out.append(c)
    # сначала подтверждённые по диапазону версий, внутри — по CVSS
    out.sort(key=lambda c: (c["version_match"] != "affected", c.get("cvss") is None, -(c.get("cvss") or 0)))
    return out[:limit], stats


def enrich_with_cve(cfg, ports):
    """По каждому открытому порту с известным продуктом добавляем кандидатов CVE."""
    per_service = int(cfg.get("cve_per_service", 8))
    max_services = int(cfg.get("cve_max_services", 10))
    cache = {}            # (vendor,product) -> список кандидатов
    findings = []
    queried = 0
    for p in ports:
        if p.get("state") != "open":
            continue
        # источник vendor/product/version: сперва CPE, затем product+version
        vendor = prod = ver = None
        for cpe in p.get("cpe", []) or []:
            parsed = parse_cpe(cpe)
            if parsed:
                vendor, prod, cpe_ver = parsed
                ver = cpe_ver or p.get("version")
                break
        if not prod and p.get("product"):
            # без CPE vendor неизвестен — CIRCL требует vendor, пропускаем честно
            findings.append({
                "port": p.get("port"),
                "service": p.get("service"),
                "product": p.get("product"),
                "version": p.get("version"),
                "cve_lookup": "skipped",
                "reason": "нет CPE от nmap — vendor неизвестен, автосверка пропущена",
                "candidates": [],
            })
            continue
        if not prod:
            continue
        key = (vendor, prod)
        if key not in cache:
            if queried >= max_services:
                continue
            queried += 1
            # без версии фильтровать нечем — берём одну страницу самых свежих
            pages = int(cfg.get("cve_max_pages", 10)) if ver else 1
            try:
                cache[key] = cve_records(cfg, vendor, prod, pages)
            except (urllib.error.URLError, ValueError, TimeoutError) as e:
                cache[key] = {"error": str(e)}
        res = cache[key]
        entry = {
            "port": p.get("port"),
            "service": p.get("service"),
            "product": p.get("product") or prod,
            "version": ver,
            "cpe_vendor_product": "%s/%s" % (vendor, prod),
        }
        if isinstance(res, dict) and "error" in res:
            entry["cve_lookup"] = "error"
            entry["reason"] = res["error"]
            entry["candidates"] = []
        else:
            entry["cve_lookup"] = "ok"
            entry["candidates"], entry["version_filter"] = cve_candidates(cfg, res[0], res[1], ver, prod, per_service)
        findings.append(entry)
    return {
        "note": "Кандидаты CVE по продукту (CIRCL cve-search), отобранные по диапазонам версий "
                "из записи CVE (version_match: affected = версия в диапазоне, unknown = диапазона нет). "
                "НЕ подтверждённые уязвимости: применимость к конфигурации "
                "проверяет аналитик/стадия LLM.",
        "services_queried": queried,
        "findings": findings,
    }


# --- Черновик отчёта и Telegram ---------------------------------------------
# Последний этап конвейера. Файлы пишет сервис, а не n8n: в n8n v2 доступ узлов
# к диску закрыт, и защиту мы не снимаем. Имя файла строится только из цели,
# прошедшей белый список, — путь из запроса не принимается.

SECRETS_PATH = os.path.join(HERE, "secrets.json")


def load_secrets():
    """secrets.json (не в git): telegram_bot_token, telegram_chat_id. Нет файла — {}."""
    try:
        with open(SECRETS_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_report(cfg, target, markdown, facts):
    reports_dir = cfg.get("reports_dir") or os.path.join(os.path.dirname(HERE), "recon-reports")
    os.makedirs(reports_dir, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y-%m-%d_%H%M%S")
    base = "%s_%s" % (re.sub(r"[^a-zA-Z0-9.-]", "_", target), stamp)
    md_path = os.path.join(reports_dir, base + ".md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(markdown)
    json_path = None
    if facts is not None:
        json_path = os.path.join(reports_dir, base + ".json")
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(facts, f, ensure_ascii=False, indent=2)
    return {"saved": True, "path": md_path, "facts_path": json_path, "bytes": len(markdown.encode("utf-8"))}


def send_telegram(text):
    """Отправка ТОЛЬКО в один чат из secrets.json (личный чат владельца)."""
    sec = load_secrets()
    token = (sec.get("telegram_bot_token") or "").strip()
    chat_id = str(sec.get("telegram_chat_id") or "").strip()
    if not token or not chat_id:
        return {"sent": False, "reason": "нет telegram_bot_token / telegram_chat_id в recon-service/secrets.json"}
    body = json.dumps({"chat_id": chat_id, "text": text[:4000],
                       "disable_web_page_preview": True}).encode("utf-8")
    req = urllib.request.Request(
        "https://api.telegram.org/bot%s/sendMessage" % token, data=body,
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            ok = json.loads(resp.read().decode("utf-8", "replace")).get("ok")
        return {"sent": bool(ok)}
    except (urllib.error.URLError, ValueError, TimeoutError) as e:
        # токен в тексте ошибки не возвращаем
        return {"sent": False, "reason": str(e).replace(token, "<token>")}


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _check_token(self, cfg):
        want = cfg.get("token", "")
        if not want:
            return True
        return self.headers.get("X-Token", "") == want

    def do_GET(self):
        cfg = load_config()
        if self.path == "/health":
            self._send(200, {"ok": True})
        elif self.path == "/targets":
            self._send(200, {"allowed_targets": cfg.get("allowed_targets", [])})
        else:
            self._send(404, {"error": "not found", "endpoints": ["/health", "/targets", "POST /scan", "POST /cve",
                                                               "POST /report", "POST /notify"]})

    def do_POST(self):
        cfg = load_config()
        if self.path not in ("/scan", "/cve", "/report", "/notify"):
            self._send(404, {"error": "not found",
                             "endpoints": ["POST /scan", "POST /cve", "POST /report", "POST /notify"]})
            return
        if not self._check_token(cfg):
            self._send(401, {"error": "bad token"})
            return
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            self._send(400, {"error": "invalid JSON body"})
            return
        if self.path == "/cve":
            self._handle_cve(cfg, data)
            return
        if self.path == "/notify":
            text = (data.get("text") or "").strip()
            if not text:
                self._send(400, {"error": "field 'text' is required"})
                return
            self._send(200, send_telegram(text))
            return
        target = (data.get("target") or "").strip()
        if not target:
            self._send(400, {"error": "field 'target' is required"})
            return
        allowed = cfg.get("allowed_targets", [])
        if self.path == "/report":
            if target not in allowed:
                self._send(403, {"error": "target not allowed", "target": target})
                return
            markdown = data.get("markdown") or ""
            if not markdown:
                self._send(400, {"error": "field 'markdown' is required"})
                return
            self._send(200, save_report(cfg, target, markdown, data.get("facts")))
            return
        if target not in allowed:
            self._send(403, {
                "error": "target not allowed",
                "message": "Цель не в белом списке. Добавь её в config.json -> allowed_targets, "
                           "только если у тебя есть явное разрешение на сканирование.",
                "target": target,
                "allowed_targets": allowed,
            })
            return
        try:
            result = run_scan(cfg, target)
        except subprocess.TimeoutExpired:
            self._send(504, {"error": "nmap timeout", "target": target})
            return
        except Exception as e:  # noqa
            self._send(500, {"error": "scan failed", "detail": str(e), "target": target})
            return
        self._send(200, result)

    def _handle_cve(self, cfg, data):
        # Принимаем: {"ports":[...]} (весь результат /scan) ИЛИ один сервис
        # {"product":..,"version":..,"cpe":[...]}.
        ports = data.get("ports")
        if not isinstance(ports, list):
            if data.get("product") or data.get("cpe"):
                one = dict(data)
                one.setdefault("state", "open")
                ports = [one]
            else:
                self._send(400, {
                    "error": "нужно поле 'ports' (список из /scan) или один сервис с 'product'/'cpe'",
                })
                return
        try:
            result = enrich_with_cve(cfg, ports)
        except Exception as e:  # noqa
            self._send(500, {"error": "cve lookup failed", "detail": str(e)})
            return
        self._send(200, result)


def main():
    cfg = load_config()
    host = cfg.get("host", "127.0.0.1")
    port = int(cfg.get("port", 8799))
    srv = ThreadingHTTPServer((host, port), Handler)
    print("recon-service слушает http://%s:%d" % (host, port))
    print("Разрешённые цели:", cfg.get("allowed_targets", []))
    print("Эндпоинты: GET /health, GET /targets, POST /scan {\"target\":\"...\"}, POST /cve {\"ports\":[...]},")
    print("           POST /report {\"target\",\"markdown\",\"facts\"}, POST /notify {\"text\"}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
