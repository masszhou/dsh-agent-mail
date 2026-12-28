"""Settings never come from the Cell. Exercise project isolation and wire evidence."""
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"host"))
import codex_settings as settings
from check import Uncertain

if __package__:
    from . import test_desktop_bridge as app
else:
    import test_desktop_bridge as app


class Preferences(unittest.TestCase):
    def setUp(self):
        lab = self.ui = app.DesktopBridge()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        self.host = lab.host

    def save(self, values, *, project=False, fails=False):
        scope = dict(target="worker",grant=self.host.key) if project else {}
        return self.ui.wire(dict(action="preferences",values=values,**scope),fails=fails)

    def test_inheritance_including_config_profile_and_removal(self):
        with tempfile.TemporaryDirectory() as directory:
            home=Path(directory)
            (home/".codex").mkdir()
            (home/".codex/config.toml").write_text(
                'model="base"\nprofile="active"\n[profiles.active]\nmodel_reasoning_effort="high"\nother="ignore"')
            with patch.object(Path,"home",return_value=home):
                self.assertEqual(settings.local(),dict(model="base",effort="high"))
                self.assertEqual(settings.arguments(True),[])
                self.assertIn('model_reasoning_effort="high"',settings.arguments())
        self.save(dict(model="one",effort="medium",tier="priority",minutes=88,interval=0))
        self.save(dict(model="two",minutes=123),project=True)
        data = self.ui.app("snapshot")["codex"]
        self.assertEqual(data["projects"]["worker"],dict(model="two",minutes=123))
        prefs=settings.resolve(data,"worker")
        self.assertEqual((prefs["model"],prefs["effort"],prefs["tier"],prefs["minutes"]),("two","medium","priority",123))
        self.assertEqual(settings.resolve(data,"other")["model"],"one")
        with settings.bind(self.host.worker,"job",prefs):
            args=settings.arguments(True)
            self.assertIn('model="two"',args)
            self.assertIn('model_reasoning_effort="medium"',args)
            self.assertIn('service_tier="priority"',args)
        self.assertEqual(settings.arguments(True),[])
        self.save({},project=True)
        self.assertEqual(self.ui.app("snapshot")["codex"]["projects"],{})
        self.save({})
        self.assertEqual(settings.resolve(settings.load(self.host.root),"worker"),settings.DEFAULT)

    def test_bad_values_and_stale_target_rejected(self):
        for data in [dict(model='bad"\nkey="val'),dict(effort=[]),dict(model=""),dict(tier=False),
                     dict(interval=-1),dict(stages=1),dict(accept="false"),dict(queue=61),dict(approval=0),
                     dict(minutes=0),dict(hourly=True),dict(minutes=481),dict(extra="no")]:
            with self.assertRaises(ValueError):
                settings.clean(data)
        self.save(dict(hourly=2),project=True,fails=True)
        self.ui.wire(dict(action="preferences",target="worker",grant="0"*64,values={}),fails=True)
        self.assertEqual(settings.load(self.host.root),{"global":{},"projects":{}})

    def test_pinned_overrides_before_approval_and_private_actuals(self):
        self.save(dict(model="sample",effort="medium",minutes=72,interval=3))
        row=self.ui.lab.send(run=False)
        self.assertEqual(row["progress"],dict(milestones=["ACCEPTED"],steps=0,stages=True,accept=True,interval=3))
        self.save(dict(model="different"))
        prefs=self.host.worker.preferences(row["job"],"worker")
        self.assertEqual(prefs["model"],"sample")
        with settings.bind(self.host.worker,row["job"],prefs):
            settings.handshake(dict(model="sample",reasoningEffort="medium"))
            settings.usage(dict(totalTokens=50,inputTokens=30,outputTokens=20),cumulative=True)
            settings.usage(dict(totalTokens=70,inputTokens=45,outputTokens=25),cumulative=True)
            self.assertEqual(self.ui.app("detail",id=row["job"])["codex"]["total"],70)
            with self.assertRaises(Uncertain):
                settings.handshake(dict(model="different",reasoningEffort="medium"))
            self.assertTrue(self.ui.app("detail",id=row["job"])["codex"]["mismatch"])
        self.assertNotIn("sample",json.dumps(row))

    def test_queue_expiry_and_approval_pause(self):
        self.save(dict(queue=1))
        row=self.ui.lab.send(run=False)
        with settings.bind(self.host.worker,row["job"],settings.DEFAULT):
            start=time.monotonic()
            with settings.waiting("tool"):
                self.assertEqual(self.host.receipt(row["job"])["code"],"WAITING_TOOL")
                time.sleep(.01)
            self.assertGreater(settings.deadline(start),start+.008)
        self.assertEqual(settings.deadline(start),start)
        self.assertEqual(self.host.receipt(row["job"])["code"],"HOST_CONTINUING")
        self.host.worker.change(row["job"],"cancelled","CANCELLED")
        row=self.ui.lab.send(goal="Queued second task",run=False)
        from datetime import datetime,timedelta
        later=datetime.fromisoformat(self.host.now)+timedelta(seconds=61)
        self.host.worker.clock=lambda:later.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.host.worker.work()
        self.assertEqual(self.host.receipt(row["job"])["state"],"expired")
