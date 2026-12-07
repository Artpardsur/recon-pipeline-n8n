# -*- coding: utf-8 -*-
"""
Запускалка конвейера разведки: recon-service + Ollama + n8n.

  python pipeline.py start                 — поднять recon-service, Ollama и n8n (в фоне, журналы в recon-reports\\logs)
  python pipeline.py import                — пересобрать воркфлоу из n8n\\build_workflow.py и загрузить в n8n (n8n должен быть остановлен)
  python pipeline.py run [--active] [--target scanme.nmap.org]
                                           — один прогон через вебхук + время каждого этапа из базы n8n
  python pipeline.py bench --passive 3 --active 1
                                           — серия прогонов и сводка: медиана и разброс по этапам
  python pipeline.py stop                  — остановить всё, что слушает 5678 / 8799 / 11434

Время этапов берётся из того, что записал сам n8n (executionTime каждого узла),
а общее — и по n8n, и секундомером со стороны вызывающего.
"""
import argparse
import datetime
import json
import os
import socket
import sqlite3
import statistics
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
N8N_DIR = os.path.join(ROOT, "n8n")
N8N_BIN = os.path.join(N8N_DIR, "node_modules", "n8n", "bin", "n8n")
N8N_DATA = os.path.join(N8N_DIR, "data")
N8N_DB = os.path.join(N8N_DATA, ".n8n", "database.sqlite")
OLLAMA_EXE = os.environ.get("OLLAMA_EXE", "ollama")  # путь к ollama, если её нет в PATH
REPORTS = os.path.join(ROOT, "recon-reports")
LOGS = os.path.join(REPORTS, "logs")
TIMINGS = os.path.join(REPORTS, "timings.jsonl")
WORKFLOW_ID = "reconPipeline19n"
WEBHOOK = "http://127.0.0.1:5678/webhook/recon"

PORTS = {"recon-service": 8799, "ollama": 11434, "n8n": 5678}

# Этапы для отчёта: этап = группа узлов n8n.
STAGES = [
    ("Старт + белый список", ["Webhook", "Запуск вручную", "Параметры", "Белый список", "Гейт"]),
    ("DNS (DoH)", ["DNS-запросы", "DoH", "Разбор DNS"]),
    ("Сертификаты (crt.sh)", ["CT-запросы", "crt.sh", "Разбор CT"]),
    ("Shodan InternetDB", ["IP для InternetDB", "InternetDB", "Разбор InternetDB"]),
    ("CVE по CPE (CIRCL)", ["CVE пассив"]),
    ("nmap (активно)", ["nmap"]),
    ("CVE по nmap (CIRCL)", ["CVE по nmap"]),
    ("Сборка фактов + промпт", ["Активный этап?", "Собрать факты", "Промпт"]),
    ("LLM-черновик (Ollama)", ["LLM"]),
    ("Черновик .md + сохранение", ["Черновик", "Сохранить"]),
    ("Telegram", ["Telegram", "Итог"]),
]

N8N_ENV = {
    "N8N_USER_FOLDER": N8N_DATA,
    "N8N_PORT": "5678",
    # см. n8n.cmd: без этого n8n висит при старте, если сеть режет исходящие
    "N8N_DIAGNOSTICS_ENABLED": "false",
    "N8N_VERSION_NOTIFICATIONS_ENABLED": "false",
    "N8N_TEMPLATES_ENABLED": "false",
    "N8N_PERSONALIZATION_ENABLED": "false",
    "N8N_HIRING_BANNER_ENABLED": "false",
}


def listening(port):
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def spawn(name, cmd, env=None, cwd=None):
    os.makedirs(LOGS, exist_ok=True)
    log = open(os.path.join(LOGS, name + ".log"), "ab")
    flags = 0x08000000 | 0x00000200  # CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
    full_env = dict(os.environ, **(env or {}))
    full_env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=full_env, cwd=cwd,
                            creationflags=flags if os.name == "nt" else 0)


def wait_port(port, timeout):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if listening(port):
            return time.time() - t0
        time.sleep(0.5)
    return None


def cmd_start(_args):
    plan = [
        ("recon-service", [sys.executable, "-I", os.path.join(HERE, "server.py")], None, HERE, 15),
        ("ollama", [OLLAMA_EXE, "serve"], None, None, 30),
        ("n8n", ["node", N8N_BIN, "start"], N8N_ENV, N8N_DIR, 180),
    ]
    for name, cmd, env, cwd, timeout in plan:
        port = PORTS[name]
        if listening(port):
            print("%-14s уже слушает :%d" % (name, port))
            continue
        t0 = time.time()
        spawn(name, cmd, env, cwd)
        took = wait_port(port, timeout)
        if took is None:
            print("%-14s НЕ поднялся за %d с — смотри %s" % (name, timeout, os.path.join(LOGS, name + ".log")))
            return 1
        print("%-14s поднялся за %.1f с (:%d)" % (name, time.time() - t0, port))
    # n8n открывает порт раньше, чем регистрирует вебхуки
    for _ in range(60):
        try:
            urllib.request.urlopen("http://127.0.0.1:5678/healthz/readiness", timeout=2)
            break
        except Exception:  # noqa
            time.sleep(1)
    return 0


def cmd_import(_args):
    if listening(PORTS["n8n"]):
        print("Останови n8n перед импортом: python pipeline.py stop")
        return 1
    subprocess.run([sys.executable, os.path.join(N8N_DIR, "build_workflow.py")], check=True)
    env = dict(os.environ, **N8N_ENV)
    wf = os.path.join(N8N_DIR, "recon-pipeline.json")
    subprocess.run(["node", N8N_BIN, "import:workflow", "--input=" + wf], env=env, check=True, cwd=N8N_DIR)
    subprocess.run(["node", N8N_BIN, "publish:workflow", "--id=" + WORKFLOW_ID], env=env, check=True, cwd=N8N_DIR)
    # 19.11 дважды: первый старт n8n после import выполняет ПРЕДЫДУЩУЮ версию (импорт кладёт
    # в очередь публикации старую), после второго старта — новую. Делаем этот цикл сами.
    print("Прогреваю n8n (старт → стоп), чтобы он подхватил новую версию…")
    if cmd_start(None) == 0:
        time.sleep(20)
    cmd_stop_port(PORTS["n8n"])
    print("Готово. Дальше: python pipeline.py start")
    return 0


def parse_flatted(text):
    """n8n хранит данные выполнения в формате flatted: строки внутри объектов — индексы."""
    arr = json.loads(text)
    done = set()

    def revive(i):
        v = arr[i]
        if isinstance(v, (dict, list)) and i not in done:
            done.add(i)
            keys = list(v.keys()) if isinstance(v, dict) else range(len(v))
            for k in keys:
                if isinstance(v[k], str):
                    v[k] = revive(int(v[k]))
        return v

    return revive(0)


def _ts(s):
    s = s.replace("T", " ").replace("Z", "")
    return datetime.datetime.fromisoformat(s[:23])


def execution_timings(exec_id):
    con = sqlite3.connect("file:%s?mode=ro" % N8N_DB.replace("\\", "/"), uri=True, timeout=10)
    try:
        row = con.execute("select status, startedAt, stoppedAt from execution_entity where id=?",
                          (int(exec_id),)).fetchone()
        data = con.execute("select data, workflowVersionId from execution_data where executionId=?",
                           (int(exec_id),)).fetchone()
        published = con.execute("select activeVersionId from workflow_entity where id=?", (WORKFLOW_ID,)).fetchone()
    finally:
        con.close()
    if published and data[1] != published[0]:
        # 19.11: сразу после import n8n однажды выполнил старую версию — после перезапуска прошло
        print("ВНИМАНИЕ: выполнена версия %s, опубликована %s — перезапусти n8n (stop + start)" % (data[1], published[0]))
    status, started, stopped = row
    run = parse_flatted(data[0])
    run_data = run["resultData"]["runData"]
    nodes = {}
    llm = {}
    for name, runs in run_data.items():
        nodes[name] = sum((r.get("executionTime") or 0) for r in runs) / 1000.0
        if name == "LLM":
            try:
                body = runs[0]["data"]["main"][0][0]["json"]["body"]
                llm = {"load_s": round(body.get("load_duration", 0) / 1e9, 2),
                       "prompt_tokens": body.get("prompt_eval_count"),
                       "prompt_s": round(body.get("prompt_eval_duration", 0) / 1e9, 2),
                       "answer_tokens": body.get("eval_count"),
                       "answer_s": round(body.get("eval_duration", 0) / 1e9, 2)}
            except (KeyError, IndexError, TypeError):
                pass
    error = run["resultData"].get("error")
    stages = {}
    for title, members in STAGES:
        hit = [m for m in members if m in nodes]
        if hit:
            stages[title] = round(sum(nodes[m] for m in hit), 3)
    total = (_ts(stopped) - _ts(started)).total_seconds() if stopped else None
    return {"status": status, "n8n_total_s": total, "stages_s": stages,
            "nodes_s": {k: round(v, 3) for k, v in nodes.items()}, "llm": llm,
            "error": (error or {}).get("message") if isinstance(error, dict) else error}


def run_once(target, active):
    body = json.dumps({"target": target, "active": active}).encode("utf-8")
    req = urllib.request.Request(WEBHOOK, data=body, headers={"Content-Type": "application/json"})
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=1800) as resp:
        out = json.loads(resp.read().decode("utf-8"))
    wall = time.time() - t0
    time.sleep(1.5)  # n8n дописывает данные выполнения после ответа
    tm = execution_timings(out["execution_id"])
    rec = {"at": datetime.datetime.now().isoformat(timespec="seconds"), "target": target,
           "active": active, "wall_s": round(wall, 2), "result": out, **tm}
    os.makedirs(REPORTS, exist_ok=True)
    with open(TIMINGS, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def print_run(rec):
    print("Прогон %s: %s, %.1f с секундомером, %.1f с по n8n, статус %s" % (
        rec["result"].get("execution_id"), "активный" if rec["active"] else "пассивный",
        rec["wall_s"], rec["n8n_total_s"] or -1, rec["status"]))
    for k, v in rec["stages_s"].items():
        print("   %-28s %7.2f с" % (k, v))
    if rec["llm"]:
        print("   LLM внутри:", rec["llm"])
    print("   черновик:", rec["result"].get("report"))
    print("   telegram:", rec["result"].get("telegram"))


def cmd_run(args):
    print_run(run_once(args.target, args.active))
    return 0


def summarize(recs, label):
    print("\n== %s: %d прогон(а)" % (label, len(recs)))
    keys = []
    for r in recs:
        for k in r["stages_s"]:
            if k not in keys:
                keys.append(k)
    rows = [(k, [r["stages_s"][k] for r in recs if k in r["stages_s"]]) for k in keys]
    rows.append(("ВСЕГО по n8n", [r["n8n_total_s"] for r in recs]))
    rows.append(("ВСЕГО секундомером", [r["wall_s"] for r in recs]))
    for k, vals in rows:
        print("   %-28s медиана %7.2f с   разброс %.2f–%.2f   n=%d" % (
            k, statistics.median(vals), min(vals), max(vals), len(vals)))


def cmd_bench(args):
    passive, active = [], []
    for i in range(args.passive):
        r = run_once(args.target, False)
        print_run(r)
        passive.append(r)
    for i in range(args.active):
        r = run_once(args.target, True)
        print_run(r)
        active.append(r)
    if passive:
        summarize(passive, "Пассивный режим")
    if active:
        summarize(active, "Пассив + nmap")
    return 0


def cmd_stop_port(*ports):
    out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True).stdout.decode("cp866", "replace")
    pids = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[3] == "LISTENING":
            port = parts[1].rsplit(":", 1)[-1]
            if port.isdigit() and int(port) in ports:
                pids.add(parts[4])
    for pid in pids:
        subprocess.run(["taskkill", "/PID", pid, "/T", "/F"], capture_output=True)
    for port in ports:
        for _ in range(20):
            if not listening(port):
                break
            time.sleep(0.5)
    return len(pids)


def cmd_stop(_args):
    print("остановлено процессов:", cmd_stop_port(*PORTS.values()))
    return 0


def main():
    ap = argparse.ArgumentParser(description="Конвейер разведки: запуск и замер")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("start")
    sub.add_parser("import")
    sub.add_parser("stop")
    p = sub.add_parser("run")
    p.add_argument("--target", default="scanme.nmap.org")
    p.add_argument("--active", action="store_true")
    b = sub.add_parser("bench")
    b.add_argument("--target", default="scanme.nmap.org")
    b.add_argument("--passive", type=int, default=3)
    b.add_argument("--active", type=int, default=0)
    args = ap.parse_args()
    return {"start": cmd_start, "import": cmd_import, "run": cmd_run,
            "bench": cmd_bench, "stop": cmd_stop}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
