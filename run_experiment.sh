#!/bin/sh
# Full, repeatable experiment: fresh lab -> baseline of normal traffic -> all attacks -> report.
#   ./run_experiment.sh            (BASELINE_SECONDS=120 by default)
set -e
cd "$(dirname "$0")"
BASELINE_SECONDS=${BASELINE_SECONDS:-120}
now() { python -c "import time; print(time.time())"; }

docker compose down -v >/dev/null 2>&1 || true
for f in sensor/logs/eve.json sensor/logs/fast.log sensor/logs/stats.log sensor/logs/suricata.log logs/plc_events.jsonl captures/timeline.jsonl captures/attack_run.log; do : > "$f"; done
rm -f captures/*.pcap

docker compose up -d --build
echo "waiting for Suricata to load its rules..."
until grep -aq "Engine started" sensor/logs/suricata.log 2>/dev/null; do sleep 2; done
docker compose restart hmi >/dev/null   # HMI opens its Modbus connection after the IDS is watching

sleep 5; B0=$(now)
echo "baseline: ${BASELINE_SECONDS}s of normal HMI traffic"; echo "phase=baseline" > captures/phase
sleep "$BASELINE_SECONDS"; B1=$(now)
echo "$B0 $B1" > captures/baseline_window.txt

echo "phase=attacks" > captures/phase
docker compose exec -T attacker sh /attack/scripts/run_all.sh > captures/attack_run.log 2>&1
echo "phase=done" > captures/phase

python tools/report.py --baseline-start "$B0" --baseline-end "$B1" | tee docs/results.md
