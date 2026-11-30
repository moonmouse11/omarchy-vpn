"""Disposable real-process validation of parent publication and late-claim fencing."""

import fcntl
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import fsutil
from providers.happd import ownership


def wait_json(path):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            return json.loads(path.read_text())
        except FileNotFoundError:
            time.sleep(0.01)
    raise AssertionError(f"missing result: {path.name}")


def child(root, name, gated):
    assert os.environ.get(ownership.CLAIM_ENV) == "1"
    state_path = root / "state.json"
    fd = os.open(state_path.with_suffix(".lock"), os.O_RDWR)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            busy = False
        except BlockingIOError:
            busy = True
    finally:
        os.close(fd)
    fsutil.write_json_atomic(root / f"{name}.ready", {"lock_busy": busy})
    if gated:
        wait_json(root / f"{name}.go")
    state = {
        "protocol": "v2",
        "status": "connecting",
        "pid": os.getpid(),
        "keeper_start": ownership.process_start(os.getpid()),
        "job": name,
    }
    claimed = ownership.claim(state_path, state)
    fsutil.write_json_atomic(root / f"{name}.result", {"claimed": claimed})
    if claimed:
        wait_json(root / f"{name}.release")


def parent():
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        for mode in ("publication", "cancelled", "superseded", "parent_interrupted"):
            root = Path(tmp) / mode
            root.mkdir()
            path = root / "state.json"
            children = []

            def spawn(
                name, gated=True, interrupt=False, *, root=root, path=path, children=children
            ):
                def popen(argv, **kwargs):
                    proc = subprocess.Popen(argv, **kwargs)
                    children.append(proc)
                    assert wait_json(root / f"{name}.ready")["lock_busy"]
                    assert not (root / f"{name}.result").exists()
                    if interrupt:
                        raise RuntimeError("synthetic parent cancellation before publication")
                    return proc

                return ownership.spawn_keeper(
                    path,
                    [sys.executable, __file__, "--child", str(root), name, str(int(gated))],
                    popen,
                    job=name,
                )

            try:
                if mode == "parent_interrupted":
                    try:
                        spawn("old", interrupt=True)
                    except RuntimeError:
                        pass
                    else:
                        raise AssertionError("missing interruption")
                    assert not path.exists()
                else:
                    old = spawn("old", gated=mode != "publication")
                    assert ownership.read(path)["pid"] == old.pid
                if mode in ("cancelled", "superseded"):
                    with ownership.locked(path):
                        path.unlink()
                if mode == "superseded":
                    new = spawn("new", gated=False)
                    assert wait_json(root / "new.result")["claimed"]
                    before = ownership.read(path)
                if mode != "publication":
                    fsutil.write_json_atomic(root / "old.go", {})
                actual = wait_json(root / "old.result")["claimed"]
                assert actual == (mode == "publication"), (mode, actual)
                if mode == "superseded":
                    assert ownership.read(path) == before
                    assert before["pid"] == new.pid
                elif mode != "publication":
                    assert not path.exists()
                results[mode] = True
            finally:
                for name in ("old", "new"):
                    fsutil.write_json_atomic(root / f"{name}.release", {})
                for proc in children:
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
    print(json.dumps(results))


if __name__ == "__main__":
    assert os.environ.get("OMARCHY_VPN_DISPOSABLE_HAPP_PROBE") == "1"
    if sys.argv[1:2] == ["--child"]:
        child(Path(sys.argv[2]), sys.argv[3], bool(int(sys.argv[4])))
    else:
        parent()
