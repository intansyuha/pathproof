"""One module per attack scenario (see FYP proposal, Section 8).

Each scenario implements the `ScenarioValidator` interface from
`base.py`. To add or drop a scenario (e.g. after the Week 1-2
feasibility check rules one out), add/remove its module and register
it in `ALL_SCENARIOS` below — nothing else in PathProof needs to
change.
"""

from .ad_acl_abuse import AdAclAbuseScenario
from .attribute_escalation import AttributeEscalationScenario
from .entra_connect_sync import EntraConnectSyncScenario
from .hard_soft_match import HardSoftMatchScenario
from .lab import LAB_SCENARIOS

ALL_SCENARIOS = [
    EntraConnectSyncScenario(),
    AttributeEscalationScenario(),
    HardSoftMatchScenario(),
    AdAclAbuseScenario(),
]

__all__ = ["ALL_SCENARIOS", "LAB_SCENARIOS"]
