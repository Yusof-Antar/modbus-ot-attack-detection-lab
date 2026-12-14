# Modbus/OT attack and detection lab

A small fake electrical substation in Docker. It shows:
- why Modbus TCP is dangerous (no login, no encryption),
- how an attacker can trip the plant,
- how to detect that with Suricata.

> Lab only. Everything runs on your own machine. Never point these scripts at real equipment.

## Architecture
```
 hmi 172.30.0.20 --reads--> plc 172.30.0.10:502 <--attacks-- attacker 172.30.0.66
                                   |
                          sensor (Suricata) sees all PLC traffic
```

## Run
```bash
docker compose up -d --build
docker compose logs -f hmi plc      # watch the plant
docker compose exec attacker bash   # attack from here
tail -f sensor/logs/fast.log        # alerts
```
Without Docker (PLC + HMI only): `PLC_PORT=5020 python plc/plc.py`, then `PLC_HOST=127.0.0.1 PLC_PORT=5020 python hmi/hmi.py`.

## Results
_To fill in Week 3-4: attacks table, rules table, alerts caught / false positives._

## Status
- [x] Week 1: plant (PLC + HMI) runs and was tested locally
- [ ] Docker lab running (needs Docker Desktop)
- [ ] Week 2: attack scripts + pcaps + docs/attacks.md
- [ ] Week 3: Suricata rules + detection results
- [ ] Week 4: README results, GIF, gitleaks, public repo
