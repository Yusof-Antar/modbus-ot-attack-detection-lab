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

from flask import Flask, jsonify, render_template
from pymodbus.client import ModbusTcpClient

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
    return render_template("index.html", plc=f"{PLC_HOST}:{PLC_PORT}")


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
