import os
import sqlite3

db = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent", "agent_state.db")
con = sqlite3.connect(db)
print("lines waiting in the notebook:", con.execute("SELECT COUNT(*) FROM queue").fetchone()[0])
row = con.execute("SELECT seq FROM sqlite_sequence WHERE name='queue'").fetchone()
print("last number given (seq):", row[0] if row else 0)
for path, inode, pos in con.execute("SELECT path, inode, pos FROM offsets"):
    print("bookmark:", os.path.basename(path), "-> byte", pos)
for seq, src, msg in con.execute("SELECT seq, source, raw_msg FROM queue ORDER BY seq LIMIT 5"):
    print("  waiting:", seq, src, msg)