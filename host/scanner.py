"""Filesystem change hints. A cache miss never implies permission to execute."""
import os
import re
import time


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


class Outbox:
    """Notice atomic renames cheaply and re-check in-place edits on a bounded schedule."""
    def __init__(self, path, pattern, monotonic=time.monotonic):
        self.path = path
        self.pattern = re.compile(pattern)
        self.monotonic = monotonic
        self.cache = {}
        self.last = None
        self.survey = self.audit = 0

    def changed(self, *, force=False):
        tick = self.monotonic()
        current = stamp(self.path.stat())
        if not force and self.last == current and tick < self.survey:
            return
        if tick >= self.audit:
            # Even a filesystem with coarse timestamps eventually gets a full content check.
            self.cache.clear()
            self.audit = tick + 300
        live = set()
        with os.scandir(self.path) as entries:
            for entry in entries:
                if not self.pattern.fullmatch(entry.name):
                    continue
                try:
                    key = stamp(entry.stat(follow_symlinks=False))
                except OSError:
                    continue
                live.add(entry.name)
                if self.cache.get(entry.name) != key:
                    yield self.path / entry.name, key
        for name in self.cache.keys() - live:
            del self.cache[name]
        # Capture the stamp from BEFORE enumeration. A concurrent rename must wake the next poll.
        self.last = current
        self.survey = tick + 5

    def remember(self, file, key):
        self.cache[file.name] = key
