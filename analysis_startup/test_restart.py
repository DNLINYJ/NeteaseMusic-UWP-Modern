"""Exercise recovery on the isolated test app while the original stays running."""

import json
import os
import re
import subprocess
import time
from datetime import datetime
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parent
EXE = ROOT / "restart-build" / "RestartNeteaseMusic.exe"
ORIGINAL = "1F8B0F94.122165AE053F_"
TEST = "1F8B0F94.122165AE053F.RebuildTest_"
LOGS = (
    Path(os.environ["LOCALAPPDATA"])
    / "Packages"
    / ("1F8B0F94.122165AE053F.RebuildTest_yc15719j0dst8")
    / "LocalState"
    / "log"
)


def processes(identity):
    result = {}
    for process in psutil.process_iter(["pid", "name", "exe", "create_time"]):
        info = process.info
        if info["name"] == "NeteaseMusic.exe" and identity in (info["exe"] or ""):
            result[info["pid"]] = info["create_time"]
    return result


def initialized_since(started):
    for name in ("NeteaseMusic12.log", "NeteaseMusic.cache"):
        path = LOGS / name
        if not path.exists():
            continue
        text = path.read_bytes().replace(b"\0", b"").decode("utf-8", errors="replace")
        for stamp in re.findall(r"\[(\d{8}/\d{9}):INFO:InitialHelper\.cs\(125\):InitializeDelay\]", text):
            at = datetime.strptime(stamp, "%Y%m%d/%H%M%S%f").timestamp()
            if at >= started:
                return True
    return False


def main():
    original = processes(ORIGINAL)
    records = []
    try:
        # Reject an unknown target without touching any package.
        before = processes(TEST)
        rejected = subprocess.run([str(EXE), "--unknown-target"], timeout=15)
        assert rejected.returncode != 0 and processes(TEST) == before
        for attempt in range(4):
            before = processes(TEST)
            started = time.time()
            result = subprocess.run([str(EXE), "--test"], timeout=20)
            assert result.returncode == 0, f"Activation failed: {result.returncode:#x}"
            deadline = time.monotonic() + 25
            complete = False
            while time.monotonic() < deadline:
                current = processes(TEST)
                if current and set(current).isdisjoint(before) and initialized_since(started):
                    complete = True
                    break
                time.sleep(0.3)
            preserved = processes(ORIGINAL) == original
            row = dict(
                attempt=attempt + 1,
                freshProcess=bool(current) and set(current).isdisjoint(before),
                initializationCompleted=complete,
                elapsedSeconds=round(time.time() - started, 2),
                originalProcessPreserved=preserved,
            )
            records.append(row)
            print(json.dumps(row), flush=True)
            assert preserved, "Original process changed during isolated testing"
            assert complete, "Test startup did not finish within the observation period"
    finally:
        (ROOT / "restart-test-results.json").write_text(
            json.dumps(
                {
                    "scope": "Isolated RebuildTest package only, explicit forced restart of this test instance",
                    "completion": "Original application's InitializeDelay completion log, not UI screenshot",
                    "records": records,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()
