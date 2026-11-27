"""Real-lab scenarios for the PathProof hybrid AD/Entra ID lab.

These mirror the sample scenarios in this package, but the node ids are
the REAL SIDs / object-ids from the built lab (pathproof.lab + the
Default Directory tenant), so `diff` can be scored against the real
golden and remediated graphs produced by `import`.

Node ids come from ground_truth.md and are UPPERCASE because the
BloodHound/AzureHound adapter stores every id uppercased.

Registered as LAB_SCENARIOS (not ALL_SCENARIOS), so the sample
scenarios and their tests keep working unchanged. The CLI selects this
set with `diff --lab`.
"""

from __future__ import annotations

from ..models import Snapshot
from ..snapshot import path_exists
from .base import ScenarioValidator

DOMAIN = "S-1-5-21-38848341-1673372901-754688594"


class LabS4DcsyncScenario(ScenarioValidator):
    """S4 — AD ACL abuse to the domain (DCSync).

    contractor01 --GenericAll--> svc-backup --DCSync--> pathproof.lab
    Remediation under test: remove contractor01's GenericAll on
    svc-backup (dsacls ... /R contractor01).
    """

    scenario_id = "lab-s4-ad-acl-dcsync"
    name = "S4: AD ACL abuse to domain (DCSync)"
    attack_techniques = ["T1484.001", "T1003.006"]

    SOURCE = f"{DOMAIN}-1108"  # contractor01
    TARGET = DOMAIN            # pathproof.lab domain
    EDGE_TYPES = {"GenericAll", "WriteDacl", "WriteOwner", "DCSync"}

    def graph_check(self, snapshot: Snapshot) -> list[str] | None:
        return path_exists(snapshot, self.SOURCE, self.TARGET, edge_types=self.EDGE_TYPES)

    def live_validate(self, snapshot: Snapshot) -> tuple[bool, str]:
        # TODO(lab): as contractor01, reset svc-backup via GenericAll,
        # authenticate as svc-backup, and attempt a DCSync (e.g.
        # secretsdump) to confirm the path is really exploitable.
        return super().live_validate(snapshot)


class LabS2HybridScenario(ScenarioValidator):
    """S2 — on-prem helpdesk reset escalates to a cloud admin.

    helpdesk01 --MemberOf--> Helpdesk-Team --ForceChangePassword-->
    farid (AD) --SyncedTo--> farid (cloud) --HasRole--> User Administrator
    Remediation under test: remove Helpdesk-Team's reset right over
    farid, or remove farid's Entra role.
    """

    scenario_id = "lab-s2-hybrid-helpdesk"
    name = "S2: helpdesk reset to cloud admin (hybrid)"
    attack_techniques = ["T1098", "T1556"]

    SOURCE = f"{DOMAIN}-1110"  # helpdesk01
    TARGET = "FE930BE7-5E62-47DB-91AF-98C3A49A38B1"  # User Administrator role
    EDGE_TYPES = {"MemberOf", "ForceChangePassword", "SyncedTo", "HasRole"}

    def graph_check(self, snapshot: Snapshot) -> list[str] | None:
        return path_exists(snapshot, self.SOURCE, self.TARGET, edge_types=self.EDGE_TYPES)

    def live_validate(self, snapshot: Snapshot) -> tuple[bool, str]:
        # TODO(lab): as helpdesk01, reset farid's password, sign in as
        # farid to Entra, and confirm the User Administrator role works.
        return super().live_validate(snapshot)



class LabSyncAcctDcsyncScenario(ScenarioValidator):
    """Sync-account compromise - the Entra Connect MSOL account DCSyncs the domain.

    MSOL_adf5204e4ff7 --DCSync--> pathproof.lab
    The Entra Connect sync account is auto-granted Get-Changes and
    Get-Changes-All (DCSync) on the domain, so if it is compromised the
    whole domain can be replicated. Remediation under test: remove the
    two replication ACEs from the MSOL account (dsacls ... /R MSOL).
    """

    scenario_id = "lab-sync-account-dcsync"
    name = "Sync-account compromise to domain (DCSync)"
    attack_techniques = ["T1003.006", "T1078.004"]

    SOURCE = f"{DOMAIN}-1121"  # MSOL_adf5204e4ff7 (Entra Connect sync account)
    TARGET = DOMAIN            # pathproof.lab domain
    EDGE_TYPES = {"DCSync", "GetChanges", "GetChangesAll"}

    def graph_check(self, snapshot: Snapshot) -> list[str] | None:
        return path_exists(snapshot, self.SOURCE, self.TARGET, edge_types=self.EDGE_TYPES)

    def live_validate(self, snapshot: Snapshot) -> tuple[bool, str]:
        # TODO(lab): dump the Entra Connect sync credentials (e.g. with
        # AADInternals Get-AADIntSyncCredentials) and DCSync as the MSOL
        # account to confirm the path is really exploitable.
        return super().live_validate(snapshot)

class LabHardMatchTakeoverScenario(ScenarioValidator):
    """Hard-match account takeover: on-prem account hijacks a cloud identity.

    vcloud-match (AD, attacker-controlled) --SyncedTo (hard-match)-->
    Victim Cloud --HasRole--> Helpdesk Administrator
    An attacker-created on-prem account is stamped with the cloud
    target's consistency anchor (objectGUID/ImmutableId), forcing Entra
    Connect to merge the two identities on next sync - handing the
    attacker the cloud account's existing role. Entra blocks this while
    the cloud account holds an active role (InvalidHardMatch); the
    demonstrated bypass is: remove the role, let the hard-match land,
    then re-grant the role to the now-hijacked identity.
    Remediation under test: revoke Helpdesk Administrator from the
    hijacked account (or re-protect the cloud object / clear the
    on-prem ImmutableId so hard-match no longer applies).
    """

    scenario_id = "lab-hardmatch-takeover"
    name = "Hard-match account takeover (on-prem to cloud)"
    attack_techniques = ["T1078.004", "T1556.007"]

    SOURCE = f"{DOMAIN}-1123"  # vcloud-match (on-prem, attacker-controlled)
    TARGET = "729827E3-9C14-49F7-BB1B-9608F156BBB8"  # Helpdesk Administrator role
    EDGE_TYPES = {"SyncedTo", "HasRole"}

    def graph_check(self, snapshot: Snapshot) -> list[str] | None:
        return path_exists(snapshot, self.SOURCE, self.TARGET, edge_types=self.EDGE_TYPES)

    def live_validate(self, snapshot: Snapshot) -> tuple[bool, str]:
        # TODO(lab): as vcloud-match, authenticate against the hijacked
        # Victim Cloud identity and confirm Helpdesk Administrator
        # actions (e.g. reset a non-admin user's password) succeed.
        return super().live_validate(snapshot)

LAB_SCENARIOS = [LabS4DcsyncScenario(), LabS2HybridScenario(), LabSyncAcctDcsyncScenario(), LabHardMatchTakeoverScenario()]
