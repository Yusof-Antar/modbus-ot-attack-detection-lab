"""Fake substation PLC (Modbus TCP server) for the lab.

All values are made up. Nothing here comes from a real site.

Register map (device id 1):
  Holding registers (FC 3 read, FC 6/16 write)
    0  bus voltage (V)                  ~230
    1  frequency (Hz x 100)             ~5000 = 50.00 Hz
    2  transformer temperature (C)      ~55
    3  feeder 1 current (A)
    4  feeder 2 current (A)
    5  feeder 3 current (A)
    10 temperature trip setpoint (C)    85  <- writable setting
  Coils (FC 1 read, FC 5/15 write)
    0..2  breaker 1..3  (1 = closed / feeding power, 0 = open / tripped)

Safety logic: if transformer temperature >= trip setpoint, the PLC opens
all breakers. Lowering the setpoint over the network therefore trips the
whole substation, which is one of the attacks in this lab.
"""
import asyncio
import logging
import os
import random

from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusServerContext,
    ModbusSlaveContext,
)
from pymodbus.server import StartAsyncTcpServer

HOST = os.getenv("PLC_HOST", "0.0.0.0")
PORT = int(os.getenv("PLC_PORT", "502"))
TICK = 1.0  # seconds between process updates

logging.basicConfig(format="%(asctime)s PLC %(message)s", level=logging.INFO)
log = logging.getLogger("plc")
logging.getLogger("pymodbus").setLevel(logging.WARNING)

HR_VOLT, HR_FREQ, HR_TEMP = 0, 1, 2
HR_FEEDERS = (3, 4, 5)
HR_TRIP_SETPOINT = 10
N_BREAKERS = 3


def build_context() -> ModbusServerContext:
    hr = [0] * 20
    hr[HR_VOLT], hr[HR_FREQ], hr[HR_TEMP] = 230, 5000, 55
    hr[HR_TRIP_SETPOINT] = 85
    # pymodbus 3.7 data blocks are offset by 1, so start the block at 1
    # to make protocol address 0 map to list index 0.
    device = ModbusSlaveContext(
        hr=ModbusSequentialDataBlock(1, hr),
        co=ModbusSequentialDataBlock(1, [True] * N_BREAKERS + [False] * 7),
    )
    return ModbusServerContext(slaves=device, single=True)


async def process(ctx: ModbusServerContext) -> None:
    """Simulate the substation and log every change of a setting."""
    dev = ctx[0]
    last_breakers = dev.getValues(1, 0, N_BREAKERS)
    last_setpoint = dev.getValues(3, HR_TRIP_SETPOINT, 1)[0]
    while True:
        breakers = dev.getValues(1, 0, N_BREAKERS)
        setpoint = dev.getValues(3, HR_TRIP_SETPOINT, 1)[0]

        if breakers != last_breakers:
            log.warning("BREAKERS CHANGED %s -> %s", last_breakers, breakers)
        if setpoint != last_setpoint:
            log.warning("TRIP SETPOINT CHANGED %s -> %s C", last_setpoint, setpoint)

        temp = 55 + random.randint(-2, 3)
        if temp >= setpoint and any(breakers):
            log.error("TEMP %s C >= SETPOINT %s C -> PROTECTION TRIP, opening all breakers", temp, setpoint)
            breakers = [False] * N_BREAKERS
            dev.setValues(1, 0, breakers)

        feeders = [random.randint(80, 120) if on else 0 for on in breakers]
        values = [230 + random.randint(-3, 3), 5000 + random.randint(-8, 8), temp]
        dev.setValues(3, HR_VOLT, values + feeders)

        last_breakers, last_setpoint = breakers, setpoint
        await asyncio.sleep(TICK)


async def main() -> None:
    ctx = build_context()
    asyncio.create_task(process(ctx))
    log.info("listening on %s:%s", HOST, PORT)
    await StartAsyncTcpServer(context=ctx, address=(HOST, PORT))


if __name__ == "__main__":
    asyncio.run(main())
