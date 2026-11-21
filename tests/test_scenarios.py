import pytest

from pathproof.models import PathStatus
from pathproof.scenarios import ALL_SCENARIOS
from pathproof.scenarios.ad_acl_abuse import AdAclAbuseScenario
from pathproof.scenarios.attribute_escalation import AttributeEscalationScenario
from pathproof.scenarios.entra_connect_sync import EntraConnectSyncScenario
from pathproof.scenarios.hard_soft_match import HardSoftMatchScenario


def test_all_scenarios_registered():
    ids = {s.scenario_id for s in ALL_SCENARIOS}
    assert ids == {
        "scenario-1-entra-connect-sync",
        "scenario-2-attribute-escalation",
        "scenario-3-hard-soft-match",
        "scenario-4-ad-acl-abuse",
    }


@pytest.mark.parametrize(
    "scenario_cls",
    [EntraConnectSyncScenario, AttributeEscalationScenario, AdAclAbuseScenario],
)
def test_scenarios_1_2_4_open_in_baseline(scenario_cls, baseline_snapshot):
    scenario = scenario_cls()
    result = scenario.evaluate(baseline_snapshot)
    assert result.status == PathStatus.OPEN
    assert result.path is not None


@pytest.mark.parametrize(
    "scenario_cls",
    [EntraConnectSyncScenario, AttributeEscalationScenario, AdAclAbuseScenario],
)
def test_scenarios_1_2_4_closed_after_remediation(scenario_cls, remediated_snapshot):
    scenario = scenario_cls()
    result = scenario.evaluate(remediated_snapshot)
    assert result.status == PathStatus.CLOSED


def test_scenario_3_remains_open_in_sample_remediated_graph(remediated_snapshot):
    # Deliberately still open in sample_data/remediated_graph.json to
    # exercise the "still open" branch of the report (see ground_truth.json).
    scenario = HardSoftMatchScenario()
    result = scenario.evaluate(remediated_snapshot)
    assert result.status == PathStatus.OPEN


def test_live_validate_stub_returns_false_without_lab(baseline_snapshot):
    scenario = EntraConnectSyncScenario()
    succeeded, evidence = scenario.live_validate(baseline_snapshot)
    assert succeeded is False
    assert "not implemented" in evidence
