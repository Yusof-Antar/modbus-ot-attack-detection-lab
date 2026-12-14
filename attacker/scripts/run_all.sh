#!/bin/sh
# Runs every attack in order, with a packet capture per attack and pauses so the
# dashboard and Suricata show each one clearly. Writes /captures/timeline.jsonl
# (start/end time of each attack) so tools/report.py can match alerts to attacks.
cd /attack/scripts
: > /captures/timeline.jsonl
step() {
  name=$1; shift
  echo; echo "===== $name ====="
  tcpdump -i eth0 -U -w "/captures/$name.pcap" "host 172.30.0.10" >/dev/null 2>&1 &
  pid=$!; sleep 1
  start=$(date +%s.%N); "$@"; end=$(date +%s.%N)
  echo "{\"attack\":\"$name\",\"start\":$start,\"end\":$end}" >> /captures/timeline.jsonl
  sleep 2; kill "$pid"; sleep "${PAUSE:-8}"
}
step 1_recon          sh 1_recon.sh
step 2_read_all       python 2_read_all.py
step 3_open_breaker   python 3_open_breaker.py
step 4_lower_setpoint python 4_lower_setpoint.py
step 5_flood          python 5_flood.py
step 6_restore        python 6_restore.py
echo "all attacks done"
