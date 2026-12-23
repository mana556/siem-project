import sqlite3
import threading
from datetime import datetime, timezone


class Spool:
    def __init__(self, path):
        self.lock = threading.Lock()                       # collectors + sender share it safely
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")         # write to disk for real (crash safe)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS queue (
                seq     INTEGER PRIMARY KEY AUTOINCREMENT, -- never reuses a number, even after deletes
                ts_utc  TEXT NOT NULL,
                source  TEXT NOT NULL,
                raw_msg TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS offsets (
                path  TEXT PRIMARY KEY,   -- which log file
                inode INTEGER NOT NULL,   -- detects log rotation (new file, same name)
                pos   INTEGER NOT NULL    -- how far we have read
            );
            CREATE TABLE IF NOT EXISTS checkpoints (
                name  TEXT PRIMARY KEY,
                value INTEGER NOT NULL
            );
        """)
        self.db.commit()

    def add(self, source, raw_msg, path, inode, pos):
        """Store one line AND the new read position in ONE transaction."""
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        with self.lock, self.db:                           # "with self.db" = commit or rollback
            cur = self.db.execute(
                "INSERT INTO queue(ts_utc, source, raw_msg) VALUES (?,?,?)",
                (ts, source, raw_msg))
            self.db.execute(
                "INSERT INTO offsets(path, inode, pos) VALUES (?,?,?) "
                "ON CONFLICT(path) DO UPDATE SET inode=excluded.inode, pos=excluded.pos",
                (path, inode, pos))
            return cur.lastrowid                           # this is the seq

    def add_with_checkpoint(self, source, raw_msg, name, value, ts_utc=None):
        """Store an event and its source checkpoint in one transaction."""
        ts = ts_utc or datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S.%fZ"
        )
        with self.lock, self.db:
            cur = self.db.execute(
                "INSERT INTO queue(ts_utc, source, raw_msg) VALUES (?,?,?)",
                (ts, source, raw_msg))
            self.db.execute(
                "INSERT INTO checkpoints(name, value) VALUES (?,?) "
                "ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                (name, value))
            return cur.lastrowid

    def get_checkpoint(self, name):
        with self.lock:
            row = self.db.execute(
                "SELECT value FROM checkpoints WHERE name=?", (name,)).fetchone()
        return None if row is None else row[0]

    def set_checkpoint(self, name, value):
        with self.lock, self.db:
            self.db.execute(
                "INSERT INTO checkpoints(name, value) VALUES (?,?) "
                "ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                (name, value))

    def next_batch(self, n):
        """The n oldest unsent lines, oldest first."""
        with self.lock:
            rows = self.db.execute(
                "SELECT seq, ts_utc, source, raw_msg FROM queue ORDER BY seq LIMIT ?",
                (n,)).fetchall()
        return [{"seq": r[0], "ts_utc": r[1], "source": r[2], "raw_msg": r[3]} for r in rows]

    def ack(self, seqs):
        """The Host confirmed these lines: cross them out."""
        with self.lock, self.db:
            self.db.executemany("DELETE FROM queue WHERE seq=?", [(s,) for s in seqs])

    def get_offset(self, path):
        with self.lock:
            return self.db.execute(
                "SELECT inode, pos FROM offsets WHERE path=?", (path,)).fetchone()
    def pending_count(self):
        with self.lock:
            return self.db.execute("SELECT COUNT(*) FROM queue").fetchone()[0]