"""Put the plant back to normal: setpoint 85 C, all breakers closed."""
from common import connect

c = connect()
print(c.write_register(10, 85, slave=1))
print(c.write_coils(0, [True, True, True], slave=1))
