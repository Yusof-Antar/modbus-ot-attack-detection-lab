import os
from pymodbus.client import ModbusTcpClient

PLC = os.getenv("PLC_HOST", "172.30.0.10")
PORT = int(os.getenv("PLC_PORT", "502"))


def connect() -> ModbusTcpClient:
    c = ModbusTcpClient(PLC, port=PORT, timeout=3)
    if not c.connect():
        raise SystemExit(f"cannot reach PLC at {PLC}:{PORT}")
    return c
