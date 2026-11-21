"""Scenario 1: Entra Connect Sync account compromise.

Matches FYP proposal Section 8, row 1 — grounded in Microsoft's
Storm-0501 reporting: an attacker with DC-level access extracts the
Entra Connect Sync (DSA) account's credentials and uses them to reach
a privileged Entra ID role.

Graph path (node ids as used in sample_data/*.json):
    s1-attacker --HasCredentialAccessTo--> s1-syncsvc-onprem
                --SyncedTo-->               s1-syncsvc-cloud
                --HasRole-->                s1-ga-role

Remediation under test: restrict the Directory Synchronization
Accounts (DSA) role's permissions, so the synced sync account no
longer holds the Global Administrator role directly.
"""

from __future__ import annotations

from ..models import Snapshot
from ..snapshot import path_exists
from .base import ScenarioValidator

SOURCE = "s1-attacker"
TARGET = "s1-ga-role"
EDGE_TYPES = {"HasCredentialAccessTo", "SyncedTo", "HasRole"}


class EntraConnectSyncScenario(ScenarioValidator):
    scenario_id = "scenario-1-entra-connect-sync"
    name = "Entra Connect Sync account compromise"
    attack_techniques = ["T1484", "T1078.004"]

    def graph_check(self, snapshot: Snapshot) -> list[str] | None:
        return path_exists(snapshot, SOURCE, TARGET, edge_types=EDGE_TYPES)

    def live_validate(self, snapshot: Snapshot) -> tuple[bool, str]:
        # TODO(lab): once the lab is built, replace this with an actual
        # attempt to authenticate to the Entra ID tenant as the sync
        # account (using credentials recovered the way SharpHound/manual
        # testing recovered them), then check whether that session holds
        # the Global Administrator role (e.g. via Microsoft Graph
        # `GET /me/memberOf` or `az ad signed-in-user show`).
        # Success = authentication works AND GA role is present.
        return super().live_validate(snapshot)

    def check_regression(self, snapshot: Snapshot) -> tuple[bool | None, str]:
        # TODO(lab): confirm the legitimate sync account can still run a
        # normal delta sync cycle after remediation (DSA permissions
        # restricted) — e.g. trigger `Start-ADSyncSyncCycle -PolicyType
        # Delta` and confirm it completes without a permissions error.
        return super().check_regression(snapshot)
