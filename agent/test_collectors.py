import os
import tempfile
import time

from spool import Spool
from collectors import Collector

d = tempfile.mkdtemp()
log = os.path.join(d, "auth.log")
open(log, "w").close()                          # empty log file
spool = Spool(os.path.join(d, "state.db"))

c = Collector("auth", log, spool)
c.start()
time.sleep(1)

with open(log, "a") as f:
    for i in range(3):
        f.write(f"line {i}\n")
time.sleep(1.5)
print("after 3 lines, pending:", spool.pending_count())             # expect 3

with open(log, "a") as f:
    f.write("half a li")                        # incomplete line
time.sleep(1.5)
print("after a partial line, pending:", spool.pending_count())      # expect 3

with open(log, "a") as f:
    f.write("ne\n")                             # now it is complete
time.sleep(1.5)
print("after completing it, pending:", spool.pending_count())       # expect 4
print([b["raw_msg"] for b in spool.next_batch(10)])                 # line 0, line 1, line 2, half a line

c.stop()
c.join()

c2 = Collector("auth", log, spool)              # simulate an agent restart
c2.start()
time.sleep(1.5)
c2.stop()
c2.join()
print("after restart, pending:", spool.pending_count())             # expect 4 (nothing read twice)