import os, tempfile
from spool import Spool

s = Spool(os.path.join(tempfile.mkdtemp(), "test.db"))

for i in range(5):
    s.add("auth", f"line {i}", "/var/log/auth.log", 1, i * 10)
print("pending:", s.pending_count())                  # expect 5

batch = s.next_batch(3)
print("batch seqs:", [b["seq"] for b in batch])       # expect [1, 2, 3]

s.ack([b["seq"] for b in batch])
print("pending after ack:", s.pending_count())        # expect 2

s.add("auth", "line 5", "/var/log/auth.log", 1, 60)
print("last seq:", s.next_batch(10)[-1]["seq"])       # expect 6, not 4
print("offset:", s.get_offset("/var/log/auth.log"))   # expect (1, 60)