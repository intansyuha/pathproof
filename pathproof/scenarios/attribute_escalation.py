"""Scenario 2: Attribute-based cloud escalation.

Matches FYP proposal Section 8, row 2 — grounded in the "Sync Me Up
Scotty" technique: changing a trusted synced attribute (e.g.
department/jobTitle) on a low-privilege on-prem account pushes it, via
a dynamic group rule, into a sensitive cloud group with no cloud-side
interaction required.

Graph path:
    s2-lowpriv-user --SyncedTo-->        s2-lowpriv-cloud-user
                     --MemberOfDynamic--> s2-sensitive-group

Remediation under test: restrict which attributes are in scope for
sync (so the attribute change never reaches Entra ID), or tighten the
dynamic group's membership rule.
"""

from __future__ import annotations

from ..models import Snapshot
from ..snapshot import path_exists
from .base import ScenarioValidator

SOURCE = "s2-lowpriv-user"
TARGET = "s2-sensitive-group"
EDGE_TYPES = {"SyncedTo", "MemberOfDynamic"}


class AttributeEscalationScenario(ScenarioValidator):
    scenario_id = "scenario-2-attribute-escalation"
    name = "Attribute-based cloud escalation"
    attack_techniques = ["T1098", "T1484.002"]

    def graph_check(self, snapshot: Snapshot) -> list[str] | None:
        return path_exists(snapshot, SOURCE, TARGET, edge_types=EDGE_TYPES)

    def live_validate(self, snapshot: Snapshot) -> tuple[bool, str]:
        # TODO(lab): on the on-prem account, set the attribute the
        # dynamic group rule keys on (e.g. extensionAttribute1), trigger
        # a delta sync, then query the Entra ID group's membership (via
        # Microsoft Graph `GET /groups/{id}/members`) to confirm the
        # account was actually added.
        return super().live_validate(snapshot)

    def check_regression(self, snapshot: Snapshot) -> tuple[bool | None, str]:
        # TODO(lab): confirm a legitimate attribute change (e.g. updating
        # a user's real department for an unrelated, non-sensitive
        # dynamic group) still syncs correctly after the sync-scope
        # restriction is applied.
        return super().check_regression(snapshot)
