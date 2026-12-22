import os
import sys

count = int(sys.argv[1]) if len(sys.argv) > 1 else 10
prefix = sys.argv[2] if len(sys.argv) > 2 else "fake auth line"
default = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent", "test_logs", "auth.log")
path = sys.argv[3] if len(sys.argv) > 3 else default

with open(path, "a", encoding="utf-8") as f:
    for i in range(1, count + 1):
        f.write(f"{prefix} {i}\n")

print(f"added {count} lines to {path}")