"""Fail-closed evidence checks for the disposable real-daemon protocol spike."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GATES = (
    "observer_list",
    "observer_refuses_start",
    "fixed_provider_start",
    "custom_id_refused",
    "normal_stop",
    "finished_zero",
    "disconnect_cleanup",
    "heartbeat_survives",
    "invalid_config_rejected",
    "geo_stage",
    "system_dns_refused",
    "staged_start",
    "foreign_stop_allowed",
)


def verifier():
    spec = importlib.util.spec_from_file_location(
        "happ_v2_protocol_probe", ROOT / "tests/happ_v2_protocol_probe.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.verify


@pytest.fixture
def evidence():
    return {
        "daemon_version": "4.8.6",
        "daemon_sha256": "a" * 64,
        "core_sha256": "b" * 64,
        "client_uid": 1000,
        "daemon_uid": 0,
        "gates": dict.fromkeys(GATES, True),
    }


def test_accepts_complete_evidence(evidence):
    verifier()(evidence)


@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("bad", [None, False, 1, "true"])
def test_rejects_missing_or_false_contract_evidence(evidence, gate, bad):
    if bad is None:
        del evidence["gates"][gate]
    else:
        evidence["gates"][gate] = bad
    with pytest.raises(ValueError):
        verifier()(evidence)


@pytest.mark.parametrize(
    "field", ["daemon_version", "daemon_sha256", "core_sha256", "client_uid", "daemon_uid"]
)
def test_rejects_missing_identity(evidence, field):
    del evidence[field]
    with pytest.raises(ValueError):
        verifier()(evidence)


@pytest.mark.parametrize("version", ["", "4.8.7", "9.0.0", 4, None])
def test_rejects_unknown_daemon_version(evidence, version):
    evidence["daemon_version"] = version
    check = verifier()
    with pytest.raises(ValueError, match="daemon version"):
        check(evidence)


def test_accepts_known_newer_daemon_version(evidence):
    evidence["daemon_version"] = "4.8.11"
    verifier()(evidence)
