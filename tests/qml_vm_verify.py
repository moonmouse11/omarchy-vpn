"""Validate disposable-VM runtime observations; screenshots alone cannot pass this gate."""

import json
import re
import signal
import sys
from pathlib import Path

from qml_button_probe import verify_clicks

RUNTIME_ERRORS = re.compile(
    r"Plugin widget omarchy-vpn failed|Invalid alias reference|"
    r"Type (?:AppWindow|ServerList) unavailable|ReferenceError|TypeError|binding loop",
    re.IGNORECASE,
)


def _verify_windscribe_handover(output: Path) -> None:
    data = json.loads((output / "windscribe-handover.json").read_text())
    events = data.get("events")
    if (
        data.get("windscribe_state") != "disconnected"
        or data.get("target_connected") is not True
        or data.get("old_alive") is not False
        or data.get("old_exitcode") != -signal.SIGKILL
        or not isinstance(data.get("old_pid"), int)
        or data["old_pid"] <= 1
        or not isinstance(events, list)
    ):
        raise ValueError(f"Windscribe handover did not finish safely: {data}")
    try:
        disconnect = events.index("disconnect:new-owner")
        disconnected = events.index("status:disconnected", disconnect + 1)
        target = events.index("target-connect", disconnected + 1)
    except ValueError as error:
        raise ValueError(f"Windscribe handover evidence is incomplete: {data}") from error
    if not disconnect < disconnected < target:
        raise ValueError(f"Windscribe target started before teardown: {data}")
    signals = [event for event in events if event.startswith("signal:")]
    if not any(event.startswith("signal:SIGKILL:") for event in signals) or any(
        event.rsplit(":", 1)[-1] != str(data["old_pid"]) for event in signals
    ):
        raise ValueError(f"Windscribe probe signalled an unexpected process: {data}")


def _verify_force_confirmation(output: Path) -> None:
    target = {"provider": "WireGuard", "name": "vm-target", "subscription_id": "sub-42"}
    ordinary = ["--connect-result", "WireGuard", "vm-target", "sub-42"]
    force = ["--force-connect", "WireGuard", "vm-target", "sub-42"]
    expected = {
        "force-panel-open.json": (True, target, [ordinary]),
        "force-panel-cancelled.json": (False, None, [ordinary]),
        "force-window-open.json": (True, target, [ordinary]),
        "force-window-confirmed.json": (False, target, [ordinary, force]),
    }
    for name, (opened, retained, commands) in expected.items():
        data = json.loads((output / name).read_text())
        if (
            data.get("forceConfirmOpen") is not opened
            or data.get("forceTarget") != retained
            or data.get("commands") != commands
        ):
            raise ValueError(f"Force confirmation evidence is invalid ({name}): {data}")


def _verify_viewport_stability(output: Path) -> None:
    def read(name: str) -> dict:
        return json.loads((output / f"{name}.json").read_text())

    header_states = [
        read(name) for name in ("windscribe-selected", "expanded", "folded", "reexpanded")
    ]
    expected_header = "provider\nWindscribe"
    baseline = header_states[0]
    if baseline.get("cursorKey") != expected_header or baseline.get("cursorOffset") is None:
        raise ValueError(f"Windscribe header anchor was not captured: {baseline}")
    for state in header_states[1:]:
        if (
            state.get("cursorKey") != expected_header
            or state.get("cursorOffset") is None
            or abs(state["cursorOffset"] - baseline["cursorOffset"]) > 2
        ):
            raise ValueError(f"fold/unfold moved the clicked header: {header_states}")

    before = read("panel-scrolled-before-refresh")
    after = read("panel-scrolled-after-refresh")
    if (
        before.get("activeContentY", 0) < 100
        or before.get("topKey") == ""
        or after.get("topKey") != before.get("topKey")
        or abs(after.get("topOffset", 0) - before.get("topOffset", 0)) > 2
        or abs(after.get("activeContentY", 0) - before.get("activeContentY", 0)) > 2
    ):
        raise ValueError(f"server refresh moved the viewport: before={before}, after={after}")
    if after.get("panelDelegateCreates") != 0:
        raise ValueError(
            "same-size server refresh recreated visible delegates: "
            f"{after.get('panelDelegateCreates')}"
        )

    both_before = read("both-scrolled-before-refresh")
    both_after = read("both-scrolled-after-refresh")
    if both_before.get("panelTopKey") == both_before.get("windowTopKey"):
        raise ValueError(f"dual-surface probe did not use distinct viewports: {both_before}")
    for surface in ("panel", "window"):
        content = f"{surface}ContentY"
        key = f"{surface}TopKey"
        offset = f"{surface}TopOffset"
        if (
            both_before.get(content, 0) < 100
            or both_before.get(key) == ""
            or both_after.get(key) != both_before.get(key)
            or abs(both_after.get(offset, 0) - both_before.get(offset, 0)) > 2
            or abs(both_after.get(content, 0) - both_before.get(content, 0)) > 2
        ):
            raise ValueError(
                f"dual-surface refresh moved {surface}: before={both_before}, after={both_after}"
            )

    for surface in ("panel", "window"):
        geometry = both_after.get(f"{surface}Scrollbar", {})
        if (
            geometry.get("scrollable") is not True
            or not 0 < geometry.get("headerRight", 0) < geometry.get("scrollbarLeft", 0)
            or not 0 < geometry.get("rowRight", 0) < geometry.get("scrollbarLeft", 0)
            or not geometry.get("scrollbarLeft", 0) < geometry.get("viewWidth", 0)
        ):
            raise ValueError(f"{surface} controls overlap the scrollbar: {geometry}")

    label_short = read("bar-label-short")
    label_long = read("bar-label-long")
    if (
        label_short.get("requestedBarLabel") == label_long.get("requestedBarLabel")
        or label_short.get("displayedBarLabel") != label_long.get("displayedBarLabel")
        or abs(label_short.get("barButtonWidth", 0) - label_long.get("barButtonWidth", 0)) > 1
        or abs(label_short.get("panelCardX", 0) - label_long.get("panelCardX", 0)) > 1
        or label_short.get("panelContentWidth") != label_long.get("panelContentWidth")
    ):
        raise ValueError(
            "an open panel moved with the changing bar label: "
            f"short={label_short}, long={label_long}"
        )

    race = read("restore-race")
    if (
        race.get("raceExpectedKey") == ""
        or race.get("panelTopKey") != race.get("raceExpectedKey")
        or abs(race.get("panelTopOffset", 0)) > 2
    ):
        raise ValueError(f"an older deferred restore beat the newest snapshot: {race}")


def _verify_bounded_paste(output: Path) -> None:
    def read(name: str) -> dict:
        return json.loads((output / f"{name}.json").read_text())

    valid = read("paste-valid")
    oversize = read("paste-oversize")
    timed_out = read("paste-timeout")
    recovered = read("paste-recovered")
    url = read("paste-url")
    key = read("paste-key")
    process = read("paste-process")
    evidence = read("paste-evidence")
    required = {
        "paste_valid",
        "paste_oversize_rejected",
        "paste_timeout_recovered",
        "paste_focus_retained",
        "paste_secret_not_in_argv",
        "paste_url_field",
        "paste_key_masked",
    }
    if set(evidence) != required or any(evidence[name] is not True for name in required):
        raise ValueError(f"bounded paste evidence is incomplete: {evidence}")
    if (
        valid.get("fieldText") != "City 198"
        or valid.get("appliedFilter") != ""
        or valid.get("filterFocused") is not True
        or oversize.get("fieldText") != ""
        or oversize.get("filterFocused") is not True
        or timed_out.get("fieldText") != ""
        or timed_out.get("filterFocused") is not True
        or recovered.get("fieldText") != "City 197"
        or recovered.get("filterFocused") is not True
    ):
        raise ValueError(
            "filter bounded paste failed: "
            f"valid={valid}, oversize={oversize}, timeout={timed_out}, recovered={recovered}"
        )
    if url != {"urlText": "https://example.com/vm.bin", "urlFocused": True}:
        raise ValueError(f"URL bounded paste failed: {url}")
    if (
        not isinstance(key.get("keyLength"), int)
        or key["keyLength"] < 16
        or key.get("keyMasked") is not True
        or key.get("keyFocused") is not True
    ):
        raise ValueError(f"key bounded paste was not masked: {key}")
    if process != {"clipboardProcessSeen": True, "secretInArgv": False}:
        raise ValueError(f"clipboard secret reached process argv: {process}")
    marker = "vm-secret-DO-NOT-LEAK"
    for path in output.iterdir():
        if path.suffix in {".json", ".log", ".txt"} and marker in path.read_text(errors="ignore"):
            raise ValueError(f"clipboard secret reached evidence/log output: {path.name}")


def verify(output: Path) -> None:
    _verify_windscribe_handover(output)
    _verify_force_confirmation(output)
    _verify_viewport_stability(output)
    _verify_bounded_paste(output)
    verify_clicks(output / "button-clicks.json")
    if (output / "actions.log").read_text().strip():
        raise ValueError("filter typing invoked a vendor action")
    if RUNTIME_ERRORS.search((output / "shell-journal.txt").read_text()):
        raise ValueError("QML runtime error in journal")
    before = json.loads((output / "typed-unapplied.json").read_text())
    if before.get("fieldText") != "City 200" or before.get("appliedFilter") != "":
        raise ValueError("typing lost characters or applied before Enter")
    for surface in ("panel", "window"):
        data = json.loads((output / f"{surface}-filtered.json").read_text())
        if (
            data.get("fieldText") != "City 200"
            or data.get("appliedFilter") != "City 200"
            or data.get("serverNames") != ["VM Region - City 200 - Server 200"]
            or data.get("surface") != surface
            or data.get("inactiveModelCount") != 0
        ):
            raise ValueError(f"{surface}: filter text/result/inactive model mismatch: {data}")
    both = json.loads((output / "both-filtered.json").read_text())
    if (
        both.get("panelVisible") is not True
        or both.get("windowVisible") is not True
        or both.get("appliedFilter") != "City 199"
        or both.get("panelCount") != 2
        or both.get("windowCount") != 2
        or both.get("panelText") != "City 199"
        or both.get("windowText") != "City 199"
        or both.get("panelNames") != ["VM Region - City 199 - Server 199"]
        or both.get("windowNames") != ["VM Region - City 199 - Server 199"]
    ):
        raise ValueError(f"simultaneously visible lists lost model/filter state: {both}")


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
    print("VM_QML_TEST_PASS: full filter, exactly one matching server, no actions/runtime errors")
