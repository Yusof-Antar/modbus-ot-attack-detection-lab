#!/bin/sh
# Mitigation demo: allow-list firewall on the PLC's network interface.
# Only the HMI (172.30.0.20) may reach Modbus port 502; everything else is dropped.
#   sh tools/harden.sh          apply
#   sh tools/harden.sh undo     remove
PLC=$(docker compose ps -q plc)
if [ "$1" = "undo" ]; then RULES="iptables -F INPUT"; else
RULES="iptables -F INPUT && iptables -A INPUT -p tcp --dport 502 -s 172.30.0.20 -j ACCEPT && iptables -A INPUT -p tcp --dport 502 -j DROP && iptables -L INPUT -n -v"; fi
docker run --rm --network "container:$PLC" --cap-add NET_ADMIN alpine:3.20 sh -c "apk add -q iptables >/dev/null && $RULES"
