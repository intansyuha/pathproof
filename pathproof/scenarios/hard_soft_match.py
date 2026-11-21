"""Scenario 3: Hard/soft-match identity takeover.

Matches FYP proposal Section 8, row 3 — grounded in Semperis's
SyncJacking research (confirmed by MSRC as an Important
privilege-escalation vulnerability): an attacker creates or modifies
an on-prem account so that Entra Connect's hard- or soft-matching
logic links it to an existing, privileged cloud-only account, handing
the attacker control of that account.

Graph path:
    s3-onprem-forged --HardMatchTakeover--> s3-cloud-admin

Remediation under test: Microsoft's hardening of the matching logic
(current patch level), and/or restricting who can create or modify
on-prem UPNs/attributes that matching relies on.

Note (Week 1-2 feasibility check, per lab_setup_guide.md Section 6):
Microsoft has hardened this path on current defaults. If it does not
reproduce in your lab, that is itself a valid, reportable finding —
"mitigated by default" — not a failed scenario. Keep this module even
if the live path cannot be reproduced; the graph-level check below
still demonstrates how PathProof would have caught it had the control
not been in place.
"""

from __future__ import annotations

from ..models import Snapshot
from ..snapshot import path_exists
from .base import ScenarioValidator

SOURCE = "s3-onprem-forged"
TARGET = "s3-cloud-admin"
EDGE_TYPES = {"HardMatchTakeover", "SoftMatchTakeover"}


class HardSoftMatchScenario(ScenarioValidator):
    scenario_id = "scenario-3-hard-soft-match"
    name = "Hard/soft-match identity takeover"
    attack_techniques = ["T1556", "T1078.004"]

    def graph_check(self, snapshot: Snapshot) -> list[str] | None:
        return path_exists(snapshot, SOURCE, TARGET, edge_types=EDGE_TYPES)

    def live_validate(self, snapshot: Snapshot) -> tuple[bool, str]:
        # TODO(lab): attempt to create/modify an on-prem account whose
        # objectGUID/UPN is crafted to match the target cloud-only
        # account, run a sync cycle, then check whether the source of
        # authority for the cloud account flipped to AD (confirmable via
        # Microsoft Graph `onPremisesSyncEnabled` on that user).
        return super().live_validate(snapshot)

    def check_regression(self, snapshot: Snapshot) -> tuple[bool | None, str]:
        # TODO(lab): confirm a legitimate new-hire on-prem account still
        # syncs and provisions a new cloud account correctly (i.e. the
        # hardening doesn't break normal new-user onboarding).
        return super().check_regression(snapshot)
