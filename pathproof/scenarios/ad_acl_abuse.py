"""Scenario 4 (optional/stretch): AD ACL abuse to Domain Admin.

Matches FYP proposal Section 8, row 4 — a classic on-prem
privilege-escalation chain (e.g. GenericAll/WriteDACL abuse), included
as a reliable fallback if time allows, since it mainly exercises
skills already demonstrated through CRTP rather than testing novel
hybrid behaviour.

Graph path:
    s4-attacker --GenericAll--> s4-intermediate-account --MemberOf--> s4-domain-admins

Remediation under test: correct the ACL (remove the unintended
GenericAll/WriteDACL grant) and review for other over-broad grants.
"""

from __future__ import annotations

from ..models import Snapshot
from ..snapshot import path_exists
from .base import ScenarioValidator

SOURCE = "s4-attacker"
TARGET = "s4-domain-admins"
EDGE_TYPES = {"GenericAll", "WriteDACL", "MemberOf"}


class AdAclAbuseScenario(ScenarioValidator):
    scenario_id = "scenario-4-ad-acl-abuse"
    name = "AD ACL abuse to Domain Admin"
    attack_techniques = ["T1484.001", "T1098.001"]

    def graph_check(self, snapshot: Snapshot) -> list[str] | None:
        return path_exists(snapshot, SOURCE, TARGET, edge_types=EDGE_TYPES)

    def live_validate(self, snapshot: Snapshot) -> tuple[bool, str]:
        # TODO(lab): from the attacker account, attempt the ACL abuse
        # (e.g. reset the intermediate account's password via GenericAll,
        # then authenticate as it and confirm Domain Admins membership),
        # the same way you would for a CRTP-style AD escalation exercise.
        return super().live_validate(snapshot)

    def check_regression(self, snapshot: Snapshot) -> tuple[bool | None, str]:
        # TODO(lab): confirm legitimate delegated administration (e.g.
        # whatever the intermediate account's permissions were
        # LEGITIMATELY meant for, such as password-resetting a specific
        # OU) still works after the ACL is tightened.
        return super().check_regression(snapshot)
