import os
import threading


class Collector(threading.Thread):
    """Follows one log file and stores every complete new line in the spool."""

    def __init__(self, name, path, spool, from_start=False, poll=0.5):
        super().__init__(daemon=True)
        self.source = name
        self.path = path
        self.spool = spool
        self.from_start = from_start      # True = also ingest what is already in the file
        self.poll = poll                  # seconds to wait when there is nothing new
        self.stop_event = threading.Event()

    def stop(self):
        self.stop_event.set()

    def _open(self):
        """Open the file and put the bookmark in the right place."""
        f = open(self.path, "rb")                       # binary: byte positions stay exact
        st = os.fstat(f.fileno())
        saved = self.spool.get_offset(self.path)        # (inode, pos) or None
        if saved and saved[0] == st.st_ino and saved[1] <= st.st_size:
            f.seek(saved[1])                            # same file: continue where we stopped
        elif saved:
            f.seek(0)                                   # rotated or truncated: start of new file
        elif self.from_start:
            f.seek(0)                                   # first run, read everything
        else:
            f.seek(0, os.SEEK_END)                      # first run, only new lines
        return f, st.st_ino

    def run(self):
        f = None
        inode = None
        while not self.stop_event.is_set():
            if f is None:
                if not os.path.exists(self.path):       # file not there yet: wait
                    self.stop_event.wait(self.poll * 2)
                    continue
                f, inode = self._open()

            pos = f.tell()
            line = f.readline()

            if line.endswith(b"\n"):                    # a COMPLETE line
                text = line.decode("utf-8", errors="replace").rstrip("\r\n")
                if text:
                    # line + new bookmark saved together (one transaction)
                    self.spool.add(self.source, text, self.path, inode, f.tell())
                continue

            # Nothing complete to read: undo a half-read line, then check rotation.
            f.seek(pos)
            try:
                st = os.stat(self.path)
                if st.st_ino != inode or st.st_size < pos:
                    f.close()
                    f = None                            # reopen: new file after rotation
                    continue
            except FileNotFoundError:
                f.close()
                f = None
                continue
            self.stop_event.wait(self.poll)

        if f:
            f.close()