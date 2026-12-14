"""Attack 3: open breaker 2 (coil 1) with function code 5. Feeder 2 loses power."""
from common import connect

c = connect()
print(c.write_coil(1, False, slave=1))
