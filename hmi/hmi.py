"""Operator screen (HMI). Reads the PLC every few seconds and prints it.

This is the only machine that is SUPPOSED to talk to the PLC. In the
detection part of the lab, traffic from any other IP is suspicious.
It only reads (FC 1 and FC 3); it never writes.
"""
import os
import time
from datetime import datetime

from pymodbus.client import ModbusTcpClient

PLC_HOST = os.getenv("PLC_HOST", "127.0.0.1")
PLC_PORT = int(os.getenv("PLC_PORT", "502"))
POLL = float(os.getenv("POLL_SECONDS", "2"))


def main() -> None:
    client = ModbusTcpClient(PLC_HOST, port=PLC_PORT)
    while True:
        if not client.connected:
            client.connect()
        hr = client.read_holding_registers(0, count=11, slave=1)
        co = client.read_coils(0, count=3, slave=1)
        now = datetime.now().strftime("%H:%M:%S")
        if hr.isError() or co.isError():
            print(f"{now} HMI read error: {hr} {co}", flush=True)
        else:
            r, b = hr.registers, co.bits[:3]
            state = " ".join(f"B{i+1}:{'ON ' if on else 'OFF'}" for i, on in enumerate(b))
            print(
                f"{now} V={r[0]}V f={r[1]/100:.2f}Hz T={r[2]}C "
                f"I=[{r[3]},{r[4]},{r[5]}]A trip@{r[10]}C | {state}"
                + ("   <-- ALARM: breaker open" if not all(b) else ""),
                flush=True,
            )
        time.sleep(POLL)


if __name__ == "__main__":
    main()
