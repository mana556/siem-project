import os
import sqlite3
import sys

default = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "receiver", "siem_events.db")
con = sqlite3.connect(sys.argv[1] if len(sys.argv) > 1 else default)

invalid = con.execute("""
    SELECT COUNT(*)
    FROM events
    WHERE json_extract(payload,'$.seq') IS NOT NULL
      AND (
          json_type(payload,'$.seq') != 'integer'
          OR json_type(payload,'$.agent_id') != 'text'
      )
""").fetchone()[0]

rows = con.execute("""
    SELECT json_extract(payload,'$.agent_id') AS agent,
           MIN(json_extract(payload,'$.seq')),
           MAX(json_extract(payload,'$.seq')),
           COUNT(*),
           COUNT(DISTINCT json_extract(payload,'$.seq'))
    FROM events
    WHERE json_type(payload,'$.seq') = 'integer'
      AND json_type(payload,'$.agent_id') = 'text'
    GROUP BY agent
""").fetchall()

for agent, lo, hi, total, uniq in rows:
    print(f"agent={agent} first={lo} last={hi} rows={total} "
          f"unique={uniq} duplicates={total - uniq} MISSING={hi - lo + 1 - uniq}")

if invalid:
    print(f"WARNING: excluded {invalid} event(s) with invalid agent_id/seq values.")
