"""Cold Node client and router per turn. Git is local, HTTPS and CLI are fixtures."""
from pathlib import Path
import subprocess
import time

from test_windows import WindowFlow
import consent
import router


def exercise():
    case = WindowFlow()
    try:
        case.setUp()
        host = case.host
        client = Path(__file__).with_suffix(".mjs")
        for action in ("open", "continue", "extend", "close"):
            host.restart()
            deadline = time.monotonic() + 18
            with subprocess.Popen(["node", str(client), str(host.root), action, case.repo.tip],
                                  stdin=subprocess.DEVNULL) as child:
                try:
                    while child.poll() is None:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(action)
                        # The fixture normally freezes time. A fresh client stamps
                        # real send times, which cannot be ahead of the Host.
                        host.now = router.now()
                        host.worker.scan(force=False)
                        host.worker.work()
                        if consent.pending(host.root):
                            case.assertEqual(action, "open")
                            case.approve()
                        time.sleep(.025)
                    case.assertEqual(child.returncode, 0)
                finally:
                    if child.poll() is None:
                        child.terminate()
        case.assertEqual(len(case.turns), 4)
        case.assertEqual(len({t["host"]["preview_origin"] for t in case.turns}), 1)
    finally:
        case.doCleanups()


if __name__ == "__main__":
    exercise()
