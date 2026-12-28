"""Detect loss of SQLite history before republishing or dispatching.

An independent checkpoint guards against a missing, swapped or stale database.
It is a consistency check for a single trusted Host, not authentication.
"""

import os
import re
import sqlite3
import stat
import uuid

from check import decode, read_file


def validate_uid(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value)


def marker(root, pattern):
    try:
        row = decode(read_file(root / "private/store.json", 512))
    except FileNotFoundError:
        return None
    except (ValueError, RecursionError, OSError):
        raise ValueError("HISTORY_MARKER") from None
    if (
        not isinstance(row, dict)
        or set(row) != {"store", "dispatch"}
        or not validate_uid(row["store"], pattern)
        or (row["dispatch"] is not None and not validate_uid(row["dispatch"], pattern))
    ):
        raise ValueError("HISTORY_MARKER")
    return row


def verify(db, row):
    try:
        identities = db.execute("SELECT id FROM mailbox_identity").fetchall()
        if len(identities) != 1 or identities[0][0] != row["store"]:
            raise ValueError("HISTORY_MISMATCH")
        uid = row["dispatch"]
        if (
            uid is not None
            and not db.execute(
                """
            SELECT 1 FROM events e JOIN jobs j ON e.job=j.id JOIN deliveries d ON d.id=j.id AND d.job=j.id
            WHERE e.job=? AND e.state='dispatching'""",
                (uid,),
            ).fetchone()
        ):
            raise ValueError("HISTORY_ROLLBACK")
    except sqlite3.Error:
        raise ValueError("HISTORY_UNAVAILABLE") from None


def open_database(root, pattern, *, readonly=False):
    row = marker(root, pattern)
    path = root / "private/mail-v2.sqlite"
    try:
        info = path.lstat()
    except FileNotFoundError:
        if row:
            raise ValueError("HISTORY_MISSING") from None
        if readonly:
            return None
    else:
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
            raise ValueError("HISTORY_FILE")
    mode = "ro" if readonly else "rw" if row else "rwc"
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode)
    try:
        if row:
            verify(db, row)
        else:
            # Unknown or orphaned prior snapshots are evidence of an earlier mailbox.
            receipts = {
                name[:-5]
                for name in os.listdir(root / "in")
                if name.endswith(".json") and validate_uid(name[:-5], pattern)
            }
            if receipts:
                try:
                    known = {r[0] for r in db.execute("SELECT id FROM deliveries")}
                except sqlite3.Error:
                    raise ValueError("HISTORY_ORPHANS") from None
                if not receipts.issubset(known):
                    raise ValueError("HISTORY_ORPHANS")
        return db
    except BaseException:
        db.close()
        raise


def enroll(db, pattern):
    """Called under the worker's exclusive lock, including on legacy upgrades."""
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS mailbox_identity(id TEXT PRIMARY KEY)")
        rows = db.execute("SELECT id FROM mailbox_identity").fetchall()
        if not rows:
            identity = str(uuid.uuid4())
            db.execute("INSERT INTO mailbox_identity VALUES(?)", (identity,))
        elif len(rows) == 1 and validate_uid(rows[0][0], pattern):
            identity = rows[0][0]
        else:
            raise ValueError("HISTORY_MISMATCH")
    previous = db.execute(
        "SELECT job FROM events WHERE state='dispatching' ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    return identity, previous[0] if previous else None
