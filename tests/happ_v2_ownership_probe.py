"""Disposable-only real-daemon replacement/old-owner-close contract probe."""

import json
import os
import select
import subprocess
import sys
import time
from pathlib import Path

from happ_v2_protocol_probe import DAEMON, Client


def client():
    old = Client()
    observer = Client(observer=True)
    assert old.start().get("status") == "started"
    before = observer.running()
    replacement = subprocess.Popen(
        [sys.executable, __file__, "--replacement"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert replacement.stdout and replacement.stdin
        ready, _, _ = select.select([replacement.stdout], [], [], 8)
        assert ready, "replacement response deadline"
        response = json.loads(replacement.stdout.readline())
        # Some builds return an error while asynchronous old-process teardown completes.
        time.sleep(0.3)
        replacement.stdin.write("retry\n")
        replacement.stdin.flush()
        ready, _, _ = select.select([replacement.stdout], [], [], 8)
        assert ready, "retry response deadline"
        retry = json.loads(replacement.stdout.readline())
        active = observer.running()
        old.close()
        time.sleep(0.3)
        after_old_close = observer.running()
        assert active and after_old_close == active, "old session close affected replacement"
        replacement.stdin.close()
        replacement.wait(timeout=5)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and observer.running():
            time.sleep(0.1)
        print(
            json.dumps(
                {
                    "before": before,
                    "replacement": response,
                    "after_old_close": after_old_close,
                    "retry": retry,
                    "active": active,
                    "after_new_close": observer.running(),
                }
            ),
            flush=True,
        )
    finally:
        if replacement.poll() is None:
            replacement.kill()
            replacement.wait()
        old.close()
        observer.close()


def main():
    if os.environ.get("OMARCHY_VPN_DISPOSABLE_HAPP_PROBE") != "1":
        raise SystemExit("requires disposable runner")
    if sys.argv[1:] == ["--replacement"] and os.getuid() == 1000:
        owner = Client()
        print(json.dumps(owner.start()), flush=True)
        sys.stdin.readline()
        print(json.dumps(owner.start()), flush=True)
        sys.stdin.readline()
        owner.close()
    elif sys.argv[1:] == ["--client"] and os.getuid() == 1000:
        client()
    elif os.getuid() == 0:
        daemon = subprocess.Popen(
            [str(DAEMON)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        try:
            for _ in range(50):
                if Path("/tmp/happd-v2.sock").exists():
                    break
                time.sleep(0.1)

            def ordinary():
                os.setgroups([])
                os.setgid(1000)
                os.setuid(1000)

            return subprocess.run(
                [sys.executable, __file__, "--client"], preexec_fn=ordinary, timeout=30, check=False
            ).returncode
        finally:
            daemon.terminate()
            daemon.wait(timeout=3)
    else:
        raise SystemExit("requires disposable root daemon/ordinary client")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
