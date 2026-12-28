"""Common fixtures for alternative clients and Host parsers."""

import json
from pathlib import Path
import sys
import unittest

SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SRC / "host"))
import router

sys.path.insert(0, str(SRC / "examples"))
import mailbox_peer as peer

ID = "00000000-0000-4000-8000-000000000001"
NOW = "2030-01-01T10:00:00Z"


class Protocol(unittest.TestCase):
    def test_wire_text(self):
        for v in json.loads((SRC / "test/text-vectors.json").read_text()):
            value = v["value"] if "value" in v else v["unit"] * v["count"] + v.get("tail", "")
            wire = v.get("wire", value.replace("\r\n", "\n"))
            for field in ("task", "context"):
                with self.subTest(case=v["case"], field=field):
                    packet = dict(
                        v=2,
                        id=ID,
                        target="example",
                        task="test",
                        context=[],
                        created_at=NOW,
                        expires_at="2030-01-01T11:00:00Z",
                    )
                    packet[field] = wire if field == "task" else [wire]
                    raw = router.canonical(packet).encode()
                    try:
                        if len(raw) > 4096:
                            raise ValueError()
                        parsed = router.parse(raw, ID, NOW)
                    except ValueError:
                        self.assertFalse(v["valid"])
                    else:
                        self.assertTrue(v["valid"])
                        self.assertEqual(parsed, packet)

    def test_independent_sender(self):
        from datetime import datetime

        for v in json.loads((SRC / "test/text-vectors.json").read_text()):
            value = v["value"] if "value" in v else v["unit"] * v["count"] + v.get("tail", "")
            wire = v.get("wire", value.replace("\r\n", "\n"))
            for field in ("task", "context"):
                with self.subTest(case=v["case"], field=field):
                    args = dict(
                        target="example",
                        task="test",
                        context=[],
                        uid=ID,
                        previous=None,
                        clock=datetime.fromisoformat(NOW),
                    )
                    args[field] = value if field == "task" else [value]
                    if not v["valid"]:
                        with self.assertRaises(ValueError):
                            peer.encode(**args)
                    else:
                        raw = peer.encode(**args)
                        data = router.parse(raw, ID, NOW)
                        self.assertEqual(data[field], wire if field == "task" else [wire])

    def test_writable_inbox_refused_by_default(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "in").mkdir()
            (root / "out").mkdir()
            box = peer.Mailbox(root)
            with self.assertRaisesRegex(PermissionError, "INBOX_WRITABLE"):
                box.submit(task="sample", target="sample")
            self.assertEqual(list((root / "out").iterdir()), [])
