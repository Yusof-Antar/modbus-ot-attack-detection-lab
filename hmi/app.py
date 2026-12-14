"""HMI + security dashboard.

One process does two jobs:
  1. HMI: polls the PLC (read-only, FC 1 + FC 3) every POLL seconds.
     This is the only host that is supposed to talk to the PLC.
  2. Dashboard: a web page on :8080 that shows the live plant, history
     charts, the PLC event log and the Suricata alerts (eve.json).
"""
import json
import os
import threading
import time
from collections import Counter, deque

from flask import Flask, jsonify, render_template, request
from pymodbus.client import ModbusTcpClient

# Lab control: run the attack scripts in the attacker container and reload the
# Suricata rules, all from the browser. Uses the Docker socket (mounted into
# this container). Everything is scoped to the lab's own containers; only the
# six predefined attack scripts can be launched (no arbitrary commands).
RULES_FILE = os.getenv("RULES_FILE", "/rules/local.rules")
SURICATA_LOG = os.getenv("SURICATA_LOG", "/suricata/suricata.log")
ATTACKS = {
    "1_recon":         ("1_recon.sh", "sh"),
    "2_read_all":      ("2_read_all.py", "python"),
    "3_open_breaker":  ("3_open_breaker.py", "python"),
    "4_lower_setpoint":("4_lower_setpoint.py", "python"),
    "5_flood":         ("5_flood.py", "python"),
    "6_restore":       ("6_restore.py", "python"),
    "run_all":         ("run_all.sh", "sh"),
}
job = {"name": None, "running": False, "lines": [], "started": 0.0}
job_lock = threading.Lock()


def find_container(service: str):
    """Find a lab container by its docker-compose service name."""
    import docker  # imported lazily so the dashboard still works without the SDK
    cli = docker.from_env()
    found = cli.containers.list(filters={"label": f"com.docker.compose.service={service}"})
    if not found:
        raise RuntimeError(f"container for service '{service}' is not running")
    return found[0]


def _log(line: str) -> None:
    with job_lock:
        job["lines"].append(line)
        del job["lines"][:-600]


def _run_attack(name: str) -> None:
    script, runner = ATTACKS[name]
    try:
        cont = find_container("attacker")
    except Exception as exc:
        _log(f"[error] {exc}")
        with job_lock:
            job["running"] = False
        return
    _log(f"$ docker exec attacker {runner} {script}")
    try:
        _, stream = cont.exec_run([runner, script], workdir="/attack/scripts", stream=True)
        for chunk in stream:
            if chunk:
                for ln in chunk.decode("utf-8", "replace").splitlines():
                    _log(ln)
    except Exception as exc:
        _log(f"[error] {exc}")
    finally:
        _log(f"— finished {name} —")
        with job_lock:
            job["running"] = False

PLC_HOST = os.getenv("PLC_HOST", "127.0.0.1")
PLC_PORT = int(os.getenv("PLC_PORT", "502"))
POLL = float(os.getenv("POLL_SECONDS", "1"))
EVENT_LOG = os.getenv("EVENT_LOG", "logs/plc_events.jsonl")
EVE_LOG = os.getenv("EVE_LOG", "sensor/logs/eve.json")
ALLOWED_CLIENT = os.getenv("ALLOWED_CLIENT", "172.30.0.20")  # the HMI itself
HISTORY = 180  # points kept for the charts

app = Flask(__name__)
lock = threading.Lock()
state = {"ok": False, "error": "", "ts": 0, "values": {}, "breakers": []}
history = deque(maxlen=HISTORY)


def poll_plc() -> None:
    client = ModbusTcpClient(PLC_HOST, port=PLC_PORT, timeout=2)
    while True:
        try:
            if not client.connected:
                client.connect()
            hr = client.read_holding_registers(0, count=11, slave=1)
            co = client.read_coils(0, count=3, slave=1)
            if hr.isError() or co.isError():
                raise RuntimeError(f"{hr} {co}")
            r, b = hr.registers, list(co.bits[:3])
            values = {
                "voltage": r[0], "frequency": r[1] / 100, "temperature": r[2],
                "feeders": r[3:6], "trip_setpoint": r[10],
            }
            now = time.time()
            with lock:
                state.update(ok=True, error="", ts=now, values=values, breakers=b)
                history.append({"ts": now, **values, "breakers_on": sum(b)})
            print(f"HMI V={r[0]} f={r[1]/100:.2f} T={r[2]} I={r[3:6]} trip@{r[10]} breakers={b}", flush=True)
        except Exception as exc:  # keep polling even if the PLC is down or flooded
            with lock:
                state.update(ok=False, error=str(exc)[:200], ts=time.time())
            client.close()
        time.sleep(POLL)


def read_jsonl(path: str, limit: int = 2000) -> list:
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in deque(f, maxlen=limit):
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


@app.get("/")
def index():
    return render_template("index.html", page="dash", plc=f"{PLC_HOST}:{PLC_PORT}")


@app.get("/attacker")
def attacker_page():
    return render_template("attacker.html", page="attack", plc=f"{PLC_HOST}:{PLC_PORT}")


@app.get("/rules")
def rules_page():
    return render_template("rules.html", page="rules", plc=f"{PLC_HOST}:{PLC_PORT}")


@app.post("/api/attack/<name>")
def api_attack(name):
    if name not in ATTACKS:
        return jsonify(ok=False, error="unknown attack"), 404
    with job_lock:
        if job["running"]:
            return jsonify(ok=False, error="an attack is already running"), 409
        job.update(name=name, running=True, lines=[], started=time.time())
    threading.Thread(target=_run_attack, args=(name,), daemon=True).start()
    return jsonify(ok=True)


@app.get("/api/attack/log")
def api_attack_log():
    with job_lock:
        return jsonify(name=job["name"], running=job["running"],
                       started=job["started"], lines=list(job["lines"]))


@app.get("/api/rules")
def api_rules_get():
    try:
        with open(RULES_FILE, encoding="utf-8") as f:
            return jsonify(ok=True, rules=f.read())
    except Exception as exc:
        return jsonify(ok=False, error=str(exc)), 500


@app.post("/api/rules")
def api_rules_save():
    data = request.get_json(silent=True) or {}
    text = data.get("rules")
    if text is None:
        return jsonify(ok=False, error="no rules provided"), 400
    try:
        with open(RULES_FILE, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    except Exception as exc:
        return jsonify(ok=False, error=f"could not save: {exc}"), 500
    reloaded, message = False, ""
    try:
        find_container("sensor").kill(signal="SIGUSR2")  # Suricata live-reloads its ruleset
        reloaded, message = True, "saved · sent rule-reload signal to Suricata"
    except Exception as exc:
        message = f"saved, but could not reload Suricata automatically: {exc}"
    time.sleep(2)
    log_tail = ""
    try:
        with open(SURICATA_LOG, encoding="utf-8", errors="replace") as f:
            log_tail = "".join(deque(f, maxlen=18))
    except Exception:
        pass
    return jsonify(ok=True, reloaded=reloaded, message=message, log=log_tail)


@app.get("/api/state")
def api_state():
    with lock:
        snap = dict(state)
        hist = list(history)

    events = read_jsonl(EVENT_LOG)[-30:]

    eve = read_jsonl(EVE_LOG, 20000)
    alerts = [e for e in eve if e.get("event_type") == "alert"]
    clients = Counter(
        e.get("src_ip") for e in eve
        if e.get("dest_port") == 502 and e.get("event_type") in ("modbus", "flow", "alert")
    )
    by_rule = Counter(
        (a["alert"]["signature"], a["alert"].get("signature_id"), a["alert"].get("severity")) for a in alerts
    )
    by_src = Counter(a.get("src_ip", "?") for a in alerts)
    recent = [
        {
            "ts": a.get("timestamp", ""),
            "src": a.get("src_ip"), "dst": f'{a.get("dest_ip")}:{a.get("dest_port")}',
            "sid": a["alert"].get("signature_id"), "sig": a["alert"].get("signature"),
            "sev": a["alert"].get("severity"),
        }
        for a in alerts[-25:]
    ][::-1]
    return jsonify(
        plant=snap, history=hist, events=events[::-1],
        clients=[{"ip": ip, "events": n, "allowed": ip == ALLOWED_CLIENT} for ip, n in clients.most_common(8)],
        alerts={"total": len(alerts),
                "by_rule": [{"sig": s, "sid": sid, "sev": sev, "n": n} for (s, sid, sev), n in by_rule.most_common()],
                "by_src": by_src.most_common(), "recent": recent},
    )


if __name__ == "__main__":
    threading.Thread(target=poll_plc, daemon=True).start()
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "8080")))
