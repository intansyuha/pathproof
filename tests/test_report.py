import json

from pathproof.cli import _load_ground_truth
from pathproof.report import build_report
from pathproof.scenarios import ALL_SCENARIOS


def test_build_report_closure_rate(baseline_snapshot, remediated_snapshot, ground_truth_path):
    ground_truth = _load_ground_truth(str(ground_truth_path))
    report = build_report(
        scenarios=ALL_SCENARIOS,
        baseline=baseline_snapshot,
        remediated=remediated_snapshot,
        ground_truth=ground_truth,
    )
    # 3 of 4 planted paths (1, 2, 4) close; scenario 3 stays open by design.
    assert report.closure_rate == 0.75


def test_build_report_accuracy_vs_ground_truth(baseline_snapshot, remediated_snapshot, ground_truth_path):
    ground_truth = _load_ground_truth(str(ground_truth_path))
    report = build_report(
        scenarios=ALL_SCENARIOS,
        baseline=baseline_snapshot,
        remediated=remediated_snapshot,
        ground_truth=ground_truth,
    )
    # Every scenario's observed baseline/remediated status matches what
    # ground_truth.json says should happen (including scenario 3 staying open).
    assert report.accuracy_vs_ground_truth == 1.0


def test_report_to_dict_and_markdown_are_consistent(baseline_snapshot, remediated_snapshot, ground_truth_path):
    ground_truth = _load_ground_truth(str(ground_truth_path))
    report = build_report(
        scenarios=ALL_SCENARIOS,
        baseline=baseline_snapshot,
        remediated=remediated_snapshot,
        ground_truth=ground_truth,
    )
    as_dict = report.to_dict()
    as_markdown = report.to_markdown()

    assert len(as_dict["scenarios"]) == 4
    assert "PathProof Report" in as_markdown
    for scenario in ALL_SCENARIOS:
        assert scenario.name in as_markdown

    # round-trips through json without error
    json.dumps(as_dict)


def test_report_without_ground_truth_has_no_accuracy(baseline_snapshot, remediated_snapshot):
    report = build_report(
        scenarios=ALL_SCENARIOS,
        baseline=baseline_snapshot,
        remediated=remediated_snapshot,
        ground_truth=None,
    )
    assert report.accuracy_vs_ground_truth is None
    # closure rate is still computable from graph structure alone
    assert 0.0 <= report.closure_rate <= 1.0
