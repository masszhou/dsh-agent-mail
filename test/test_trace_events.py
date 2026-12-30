"""Host-only checks of bounded extraction and conservative fault attribution."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
from trace_events import analyze, parse


def event(op=1, layer="client", phase="return", **more):
    return dict(op=op, layer=layer, phase=phase, **more)


def encoded(row):
    return b"TRACE " + json.dumps(row).encode()


def step(number, *events, exit=0):
    return dict(step=number, exit=exit, **parse(b"\n".join(map(encoded, events)), set()))


class EventParser(unittest.TestCase):
    def test_extract_from_mixed_private_and_binary_output(self):
        rows = [event(1, phase="start"), event(999999, "tool", "error", reason="exit", line=1000000)]
        raw = b"\r\n".join([b"noise \xff /private/data", encoded(rows[0]), b"prefix " + encoded(rows[1]),
                           b"TRACE \xff", b"unrelated", encoded(rows[1])])
        self.assertEqual(parse(raw, set()), dict(events=rows, rejected=1, limited=False))

    def test_no_payloads_coercion_or_free_text(self):
        bad = [
            event("123"), event(1.0), event(True), event(0), event(1000000),
            event(reason="client-secret"), event(layer="private-name"), event(phase="ok"),
            event(reason=["exit"]), event(status=600), event(status=False), event(status=None),
            event(status="200"), event(line=-1), event(line=True), event(expected=99), event(expected=200.0),
            event(phase="start", status=503), event(phase="skip", status=503), event(line=1000001),
            event(body="sensitive"), event(layer="tool", phase="error", reason="denied"),
            {}, [], None, "arbitrary",
        ]
        raw = [encoded(row) for row in bad] + [
            encoded(event())[:-1] + b', "op": 2}', encoded(event()) + b" trailing",
            b"TRACE " + b" " * 390 + b"{}", b"TRACE not JSON",
        ]
        self.assertEqual(parse(b"\n".join(raw), {"denied"}), dict(events=[], rejected=len(raw), limited=False))

    def test_limits_keep_complete_records_only(self):
        row = encoded(event(status=401))
        huge = b"x" * (1024 * 1024)
        result = parse(row + b"\n" + row + huge + row + b"\n" + row, set())
        # A dropped partial line is counted by 'limited', not 'rejected'.
        self.assertEqual(result, dict(events=[event(status=401)] * 2, rejected=0, limited=True))
        flooded = parse((row + b"\n") * 300, set())
        self.assertEqual(len(flooded["events"]), 128)
        self.assertTrue(flooded["limited"])
        junk = parse(b"TRACE {}\n" * 300, set())
        self.assertEqual(junk, dict(events=[], rejected=128, limited=True))


class FaultAttribution(unittest.TestCase):
    def test_correlated_different_statuses_and_nonzero_tool(self):
        steps = [
            step(2, event(14, phase="start", expected=200), event(15, "tool", "start")),
            step(3, event(14, "service", "error", status=502, reason="timeout", line=24),
                 event(14, "edge", status=503), event(14, status=503)),
            step(7, event(15, "tool", "error", reason="exit"), exit=42),
        ]
        before = json.dumps(steps)
        service, cli = analyze(steps)
        self.assertEqual((service["op"], service["source"], service["reason"]), (14, "service", "timeout"))
        self.assertEqual(service["finding"], "reported_origin")
        self.assertEqual(service["basis"], "reported")
        self.assertTrue(service["translated"])
        self.assertEqual([(r["step"], r["event"]) for r in service["evidence"]], [(2,1), (3,1), (3,2), (3,3)])
        self.assertEqual(service["evidence"][1]["line"], 24)
        self.assertEqual((cli["op"], cli["source"], cli["reason"]), (15, "tool", "exit"))
        self.assertEqual(cli["evidence"][-1]["step"], 7)
        self.assertEqual(json.dumps(steps), before)

    def test_same_response_does_not_prove_origin(self):
        a, b, c = analyze([step(1, event(1, status=503),
                                 event(2, "upstream", "error", status=503, reason="unavailable"),
                                 event(2, status=503),
                                 event(3, "service", "error", status=503, reason="configuration"),
                                 event(3, "upstream", "skip"), event(3, status=503))])
        self.assertEqual(a["finding"], "symptom_only")
        self.assertIsNone(a["source"])
        self.assertEqual(b["source"], "upstream")
        self.assertEqual(c["source"], "service")
        self.assertFalse(b["translated"])
        self.assertEqual([r["basis"] for r in [a, b, c]], ["reported"] * 3)

    def test_success_and_expected_negative_are_not_incidents(self):
        self.assertEqual(analyze([step(1, event(1, status=201), event(2, status=401, expected=401),
                                       event(3, phase="start", expected=403), event(3, status=403),
                                       event(4, "build", "return"))]), [])
        failed, = analyze([step(1, event(5, status=200, expected=401))])
        self.assertEqual(failed["finding"], "symptom_only")

    def test_missing_and_conflicting_records(self):
        results = analyze([step(1, event(1, "build", "start"), event(2, "database", "skip"),
                                event(3, phase="return", expected=200), event(4, status=502),
                                event(5, "tool", "error"), event(6, phase="start")),
                           step(2, event(4, status=200), event(5, "edge", "error"), event(6, phase="start"))])
        self.assertEqual([r["finding"] for r in results], ["incomplete"] * 3 + ["conflict"] * 3)
        self.assertEqual(results[0]["missing"], ["build"])
        self.assertTrue(all(r["source"] is None for r in results))

    def test_loss_and_invalid_records_do_not_poison_other_operations(self):
        damaged = dict(step(1, event(1, "tool", "error")), limited=True)
        unrelated = dict(step(2, event(2, "service", "error", reason="mismatch")), rejected=1)
        edited = step(3, event(3, status=400))
        edited["events"].append(event(3, "database", "error", reason="hidden-value"))
        persisted = dict(step=4, events_limited=True, events=[event(4, "edge", "error")])
        results = analyze([damaged, unrelated, edited, persisted, dict(step=False, events=[]), None])
        self.assertEqual([r["finding"] for r in results],
                         ["incomplete", "reported_origin", "incomplete", "incomplete"])
        self.assertNotIn("hidden-value", json.dumps(results))


if __name__ == "__main__":
    unittest.main()
