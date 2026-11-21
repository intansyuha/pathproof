"""Convert real collector output into a PathProof snapshot.

Inputs (both optional, but give at least one):
  * a bloodhound-ce-python / SharpHound CE zip (or folder of its JSON files)
    -> on-prem AD: users, groups, computers, domains, OUs, GPOs, containers
  * an AzureHound JSON file
    -> Entra ID: users, groups, roles, apps, service principals, tenant

Output: the simple {"label", "taken_at", "nodes", "edges"} JSON that
graph_loader.load_snapshot() already reads, so `diff` and `drift` work
on the real lab without any other change.

How the conversion works (keep this for the Design chapter):
  * every AD object -> node, id = its SID / GUID ("ObjectIdentifier")
  * every ACE on an object -> edge  principal --RightName--> object
    (the principal HAS the right OVER the object)
  * group "Members" -> edge  member --MemberOf--> group
  * a principal holding both GetChanges and GetChangesAll on the domain
    -> extra edge  principal --DCSync--> domain (same rule BloodHound uses)
  * Entra role assignment -> edge  principal --HasRole--> role
  * Entra group member -> edge  member --MemberOf--> group
  * synced user (onPremisesSecurityIdentifier set) -> edge
    AD user --SyncedTo--> Entra user   (this is the hybrid bridge)
  * app owner -> edge  owner --Owns--> app
  * an app/service principal with secrets or certificates gets the
    property credential_count, so drift can spot a new secret

Known limits (say these honestly in the report):
  * only edges the collectors see; e.g. Entra PIM eligibility needs P2
  * inherited ACEs are kept, so some edges look duplicated; harmless
  * local admin / session data from computers is not converted yet
"""

from __future__ import annotations

import json
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

AD_KIND = {
    "users": "ADUser",
    "groups": "ADGroup",
    "computers": "ADComputer",
    "domains": "ADDomain",
}

AZ_KIND = {
    "AZUser": "EntraUser",
    "AZGroup": "EntraGroup",
    "AZRole": "EntraRole",
    "AZApp": "EntraApp",
    "AZServicePrincipal": "EntraApp",
    "AZTenant": "EntraTenant",
    "AZDevice": "Other",
}

TIER0_ROLE_NAMES = {"GLOBAL ADMINISTRATOR", "PRIVILEGED ROLE ADMINISTRATOR",
                    "PRIVILEGED AUTHENTICATION ADMINISTRATOR"}


class _Builder:
    def __init__(self) -> None:
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: set[tuple[str, str, str]] = set()

    def node(self, node_id: str, kind: str, name: str, **props: Any) -> None:
        node_id = node_id.upper()
        existing = self.nodes.get(node_id)
        if existing is None or existing["kind"] == "Other":
            self.nodes[node_id] = {"id": node_id, "kind": kind, "name": name,
                                   "properties": {k: v for k, v in props.items() if v is not None}}

    def edge(self, source: str, target: str, edge_type: str) -> None:
        source, target = source.upper(), target.upper()
        # principals we only know by SID (e.g. BUILTIN groups) still need a node
        for n in (source, target):
            if n not in self.nodes:
                self.nodes[n] = {"id": n, "kind": "Other", "name": n, "properties": {}}
        if source != target:
            self.edges.add((source, target, edge_type))

    def to_dict(self, label: str, taken_at: str) -> dict[str, Any]:
        return {
            "label": label,
            "taken_at": taken_at,
            "nodes": sorted(self.nodes.values(), key=lambda n: n["id"]),
            # DCSync sorted last so it is the label kept when a graph view
            # collapses several edges between the same two nodes
            "edges": [{"source": s, "target": t, "edge_type": e}
                      for s, t, e in sorted(self.edges, key=lambda x: (x[0], x[1], x[2] == "DCSync", x[2]))],
        }


# ---------- on-prem (BloodHound CE collector) ----------

def _read_bloodhound_files(path: Path) -> Iterable[tuple[str, dict]]:
    """Yield (type, file_json) for each collector JSON file in a zip or folder."""
    if path.is_dir():
        for f in sorted(path.glob("*.json")):
            data = json.loads(f.read_text(encoding="utf-8-sig"))
            yield data.get("meta", {}).get("type", ""), data
    else:
        with zipfile.ZipFile(path) as z:
            for name in sorted(z.namelist()):
                if name.endswith(".json"):
                    data = json.loads(z.read(name).decode("utf-8-sig"))
                    yield data.get("meta", {}).get("type", ""), data


def add_bloodhound(b: _Builder, path: str | Path) -> None:
    path = Path(path)
    dcsync_rights: dict[tuple[str, str], set[str]] = defaultdict(set)

    for ftype, data in _read_bloodhound_files(path):
        kind = AD_KIND.get(ftype, "Other")
        for obj in data.get("data", []):
            oid = obj["ObjectIdentifier"]
            props = obj.get("Properties", {})
            tier0 = bool(props.get("highvalue") or props.get("isTierZero"))
            if ftype == "domains":
                tier0 = True
            b.node(oid, kind, props.get("name", oid),
                   tier0=tier0 or None,
                   enabled=props.get("enabled"),
                   distinguishedname=props.get("distinguishedname"))

            for member in obj.get("Members", []) or []:
                b.edge(member["ObjectIdentifier"], oid, "MemberOf")

            for ace in obj.get("Aces", []) or []:
                right = ace["RightName"]
                b.edge(ace["PrincipalSID"], oid, right)
                if ftype == "domains" and right in ("GetChanges", "GetChangesAll"):
                    dcsync_rights[(ace["PrincipalSID"], oid)].add(right)

    for (principal, domain), rights in dcsync_rights.items():
        if {"GetChanges", "GetChangesAll"} <= rights:
            b.edge(principal, domain, "DCSync")


# ---------- cloud (AzureHound) ----------

def add_azurehound(b: _Builder, path: str | Path) -> None:
    raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    items = raw["data"] if isinstance(raw, dict) else raw

    # pass 1: nodes
    for item in items:
        k, d = item["kind"], item["data"]
        if k not in AZ_KIND:
            continue
        if k == "AZTenant":
            b.node(d["tenantId"], "EntraTenant", d.get("displayName", d["tenantId"]), tier0=True)
            continue
        name = d.get("userPrincipalName") or d.get("displayName") or d["id"]
        props: dict[str, Any] = {}
        if k == "AZRole" and d.get("displayName", "").upper() in TIER0_ROLE_NAMES:
            props["tier0"] = True
        if k in ("AZApp", "AZServicePrincipal"):
            creds = len(d.get("passwordCredentials") or []) + len(d.get("keyCredentials") or [])
            props["credential_count"] = creds
            props["appId"] = d.get("appId")
        if k == "AZUser":
            props["onPremisesSyncEnabled"] = d.get("onPremisesSyncEnabled")
        b.node(d["id"], AZ_KIND[k], name, **props)

    # pass 2: edges
    for item in items:
        k, d = item["kind"], item["data"]
        if k == "AZUser" and d.get("onPremisesSecurityIdentifier"):
            b.edge(d["onPremisesSecurityIdentifier"], d["id"], "SyncedTo")
        elif k == "AZGroup" and d.get("onPremisesSecurityIdentifier"):
            b.edge(d["onPremisesSecurityIdentifier"], d["id"], "SyncedTo")
        elif k == "AZRoleAssignment":
            for ra in d.get("roleAssignments") or []:
                b.edge(ra["principalId"], d["roleDefinitionId"], "HasRole")
        elif k == "AZGroupMember":
            for m in d.get("members") or []:
                member_id = (m.get("member") or {}).get("id") or m.get("id")
                if member_id:
                    b.edge(member_id, d["groupId"], "MemberOf")
        elif k in ("AZAppOwner", "AZServicePrincipalOwner", "AZGroupOwner"):
            target = d.get("appId") or d.get("servicePrincipalId") or d.get("groupId")
            for o in d.get("owners") or []:
                owner_id = (o.get("owner") or {}).get("id") or o.get("id")
                if owner_id and target:
                    b.edge(owner_id, _app_object_id(items, target) if k == "AZAppOwner" else target, "Owns")


def _app_object_id(items: list, app_id: str) -> str:
    """AzureHound keys app owners by appId; nodes use the object id."""
    for item in items:
        if item["kind"] == "AZApp" and item["data"].get("appId", "").upper() == app_id.upper():
            return item["data"]["id"]
    return app_id


# ---------- public entry point ----------

def build_snapshot(
    bloodhound: str | Path | None = None,
    azurehound: str | Path | None = None,
    label: str = "snapshot",
    taken_at: str | None = None,
) -> dict[str, Any]:
    if bloodhound is None and azurehound is None:
        raise ValueError("give at least one of bloodhound / azurehound")
    b = _Builder()
    if bloodhound is not None:
        add_bloodhound(b, bloodhound)
    if azurehound is not None:
        add_azurehound(b, azurehound)
    taken_at = taken_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    return b.to_dict(label, taken_at)
