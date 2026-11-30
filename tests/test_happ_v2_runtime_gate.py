"""Real keeper/packet evidence must fail closed when a scenario is absent."""

import pytest
from happ_v2_runtime_probe import RUNTIME_GATES, verify, verify_counters

IDENTITY = {
    "daemon_version": "4.8.6",
    "core_version": "26.10.31",
    "daemon_sha256": "ef77b625ce3fe071d2a0e75636e1fc085ee6c89858700563b03f0c285fac58f1",
    "core_sha256": "cc4b84d3069569f297a61f04b914f2bb37e9d202fd7b84cb50def1fc30fd40e1",
}


@pytest.fixture
def evidence():
    return {
        **IDENTITY,
        "scenarios": {kind: dict.fromkeys(RUNTIME_GATES, True) for kind in ("vless", "ss", "happ")},
        "secret_free": True,
        "cancelled": True,
        "keepalive": True,
    }


def test_complete_runtime_evidence(evidence):
    verify(evidence)


@pytest.mark.parametrize("kind", ["vless", "ss", "happ"])
@pytest.mark.parametrize("gate", RUNTIME_GATES)
def test_incomplete_runtime_evidence_rejected(evidence, kind, gate):
    del evidence["scenarios"][kind][gate]
    with pytest.raises(ValueError):
        verify(evidence)


@pytest.mark.parametrize("field", IDENTITY)
@pytest.mark.parametrize("bad", [None, "wrong"])
def test_wrong_runtime_identity_rejected(evidence, field, bad):
    if bad is None:
        del evidence[field]
    else:
        evidence[field] = bad
    with pytest.raises(ValueError):
        verify(evidence)


@pytest.mark.parametrize(
    "values",
    [
        {},
        {"marked_proxy": 0, "direct_bad": 0},
        {"marked_proxy": 5, "direct_bad": 1},
        {"marked_proxy": True, "direct_bad": 0},
    ],
)
def test_bad_packet_counters_rejected(values):
    with pytest.raises(ValueError):
        verify_counters(values)


def test_packet_counters_require_real_marked_packets():
    verify_counters({"marked_proxy": 5, "direct_bad": 0})


@pytest.mark.parametrize("field", ["cancelled", "keepalive"])
def test_missing_cancellation_or_heartbeat_rejected(evidence, field):
    evidence[field] = False
    with pytest.raises(ValueError):
        verify(evidence)


def test_secret_exposure_rejected(evidence):
    evidence["secret_free"] = False
    with pytest.raises(ValueError):
        verify(evidence)
