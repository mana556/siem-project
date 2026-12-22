import json
import os
import sqlite3
import sys

db = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "receiver", "siem_events.db")
n = int(sys.argv[1]) if len(sys.argv) > 1 else 10
for (p,) in sqlite3.connect(db).execute("SELECT payload FROM events ORDER BY id DESC LIMIT ?", (n,)):
    d = json.loads(p)
    print(d.get("agent_id"), d.get("seq"), d.get("source"), "|", d.get("raw_msg"))