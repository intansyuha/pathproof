from pathlib import Path

import pytest

from pathproof.cli import main
from pathproof.drift import DriftVerdict, detect_drift, load_approved, load_logs
from pathproof.graph_loader import load_snapshot

HIJACK = Path(__file__).parent.parent / "sample_data" / "hijacked_helpdesk"


@pytest.fixture
def golden():
    return load_snapshot(HIJACK / "golden_graph.json")


@pytest.fixture
def current():
    return load_snapshot(HIJACK / "current_graph.json")


def _verdicts(report):
    return {f.key: f.verdict for f in report.findings}


def test_full_run_labels_each_change(golden, current):
    report = detect_drift(
        golden, current,
        load_approved(HIJACK / "approved_changes.json"),
        load_logs(HIJACK / "logs.json"),
    )
    v = _verdicts(report)
    assert v[("h-newhire",)] == DriftVerdict.EXPECTED
    assert v[("h-newhire", "h-allstaff", "MemberOf")] == DriftVerdict.EXPECTED
    assert v[("h-helpdesk", "h-server-admins", "MemberOf")] == DriftVerdict.CORROBORATED
    assert v[("h-helpdesk", "h-domain", "GetChangesAll")] == DriftVerdict.CORROBORATED
    assert v[("h-helpdesk-cloud", "h-pra-role", "HasRole")] == DriftVerdict.CORROBORATED
    # no log entry for the app secret on purpose
    assert v[("h-helpdesk-cloud", "h-hr-app", "AddSecret")] == DriftVerdict.UNEXPLAINED
    assert report.suspicious


def test_new_tier0_reach_found(golden, current):
    report = detect_drift(golden, current)
    reach = {(r.principal, r.target) for r in report.new_tier0_reach}
    assert ("h-helpdesk", "h-domain") in reach
    # the approved new hire must not show up as reaching tier-0
    assert not any(r.principal == "h-newhire" for r in report.new_tier0_reach)


def test_fail_closed_without_approvals_or_logs(golden, current):
    # nothing approved and no logs: every change is UNEXPLAINED, never EXPECTED
    report = detect_drift(golden, current)
    assert all(f.verdict == DriftVerdict.UNEXPLAINED for f in report.findings)


def test_log_for_wrong_group_does_not_corroborate(golden, current):
    logs = load_logs(HIJACK / "logs.json")
    for e in logs:
        if e.object == "Server-Admins":
            e.object = "Some-Other-Group"
    report = detect_drift(golden, current, logs=logs)
    assert _verdicts(report)[("h-helpdesk", "h-server-admins", "MemberOf")] == DriftVerdict.UNEXPLAINED


def test_no_drift_when_snapshots_identical(golden):
    report = detect_drift(golden, golden)
    assert report.findings == []
    assert report.new_tier0_reach == []
    assert not report.suspicious


def test_cli_drift_exit_codes(tmp_path):
    out = tmp_path / "drift.md"
    rc = main([
        "drift",
        "--golden", str(HIJACK / "golden_graph.json"),
        "--current", str(HIJACK / "current_graph.json"),
        "--approved", str(HIJACK / "approved_changes.json"),
        "--logs", str(HIJACK / "logs.json"),
        "--out", str(out),
    ])
    assert rc == 2
    assert "UNEXPLAINED" in out.read_text(encoding="utf-8")

    rc_clean = main([
        "drift",
        "--golden", str(HIJACK / "golden_graph.json"),
        "--current", str(HIJACK / "golden_graph.json"),
        "--out", str(tmp_path / "clean.md"),
    ])
    assert rc_clean == 0
