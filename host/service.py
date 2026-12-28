"""One serial executor, independent mailboxes. No routing based on sender fields."""

from contextlib import ExitStack, contextmanager
import os
import stat

from router import Router


def separate_roots(roots):
    """Check all folders before opening any database, even through bind aliases."""
    canonical = []
    directories = set()
    for path in roots:
        root = path.resolve(strict=True)
        for previous in canonical:
            if root.is_relative_to(previous) or previous.is_relative_to(root):
                raise ValueError("OVERLAPPING_MAILBOXES")
        canonical.append(root)
    for root in canonical:
        for folder in (root, root / "out", root / "in", root / "private", root / "evidence"):
            info = folder.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("FOLDERS_INVALID")
            key = info.st_dev, info.st_ino
            if key in directories:
                raise ValueError("OVERLAPPING_MAILBOXES")
            directories.add(key)
    if not canonical:
        raise ValueError("NO_MAILBOXES")
    return canonical


class Scheduler:
    def __init__(self, workers):
        self.workers = tuple(workers)
        self.cursor = 0
        self.stopping = False
        if len(self.workers) > 1:
            for worker in self.workers:
                worker.busy_poll = self.busy_poll

    def stop(self, *_):
        self.stopping = True
        for worker in self.workers:
            worker.stopping = True

    def busy_poll(self):
        for worker in self.workers:
            try:
                worker.discovery.poll(busy=True)
            except OSError:
                # A failed handshake must never invalidate another mailbox's active turn.
                continue

    def tick(self):
        for _ in self.workers:
            if self.stopping:
                return False
            worker = self.workers[self.cursor]
            self.cursor = (self.cursor + 1) % len(self.workers)
            worker.scan(force=False)
            if worker.work():
                return True
        return False


@contextmanager
def scheduling(roots, route_for, check_cli):
    routes = [(root, route_for(root)) for root in separate_roots(roots)]
    for _, route in routes:
        check_cli(route)
    with ExitStack() as stack:
        workers = []
        for root, route in routes:
            worker = Router(root, route)
            stack.callback(worker.close)
            workers.append(worker)
        yield Scheduler(workers)
