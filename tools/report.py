"""Build the results tables for the README from Suricata's eve.json.

Usage: python tools/report.py [--baseline-start TS --baseline-end TS]
Matches each alert to the attack whose time window (+10 s) contains it,
and counts alerts during the baseline period (normal HMI traffic only).
"""
import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime

ap = argparse.ArgumentParser()
ap.add_argument("--eve", default="sensor/logs/eve.json")
ap.add_argument("--timeline", default="captures/timeline.jsonl")
ap.add_argument("--baseline-start", type=float)
ap.add_argument("--baseline-end", type=float)
a = ap.parse_args()

def ts(e):  # "2026-12-14T12:00:00.123456+0000"
    return datetime.strptime(e["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()

eve = [json.loads(l) for l in open(a.eve, encoding="utf-8") if l.strip()]
alerts = [e for e in eve if e.get("event_type") == "alert"]
steps = [json.loads(l) for l in open(a.timeline, encoding="utf-8") if l.strip()]

per = defaultdict(Counter)
for al in alerts:
    t = ts(al)
    name = next((s["attack"] for s in steps if s["start"] - 2 <= t <= s["end"] + 10), "outside attacks")
    per[name][f'{al["alert"]["signature_id"]} {al["alert"]["signature"]}'] += 1

print("| Attack | Detected | Alerts (rule: count) |\n|---|---|---|")
for s in steps:
    c = per.get(s["attack"], Counter())
    rules = "<br>".join(f"{k}: {v}" for k, v in sorted(c.items())) or "-"
    det = "yes" if c else ("n/a (restore)" if "restore" in s["attack"] else "**no**")
    print(f'| {s["attack"]} | {det} | {rules} |')
if per.get("outside attacks"):
    print(f'\nAlerts outside attack windows: {sum(per["outside attacks"].values())} {dict(per["outside attacks"])}')

if a.baseline_start:
    base = [al for al in alerts if a.baseline_start <= ts(al) <= a.baseline_end]
    mins = (a.baseline_end - a.baseline_start) / 60
    hmi = sum(1 for e in eve if e.get("event_type") == "modbus" and a.baseline_start <= ts(e) <= a.baseline_end)
    print(f"\nBaseline: {mins:.1f} min of normal HMI traffic, {hmi} Modbus transactions logged, {len(base)} alerts (false positives)")

print("\n| Rule (sid) | Alerts |\n|---|---|")
for k, v in Counter(f'{x["alert"]["signature_id"]} {x["alert"]["signature"]}' for x in alerts).most_common():
    print(f"| {k} | {v} |")
