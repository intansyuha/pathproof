"""Drift detection: spot a hijacked account by comparing graphs over time.

Idea (agreed with supervisor, 16 Nov 2026): take a trusted "golden"
snapshot of the lab while it is known to be clean. Later, take a
"current" snapshot. Every node or edge that appeared since the golden
snapshot is checked against a list of approved changes (e.g. a
change ticket for a new hire). Anything not approved is suspicious.
If an exported Windows Security / Entra audit log also shows the
matching action, the finding is corroborated.

Each new edge/node gets one verdict:

    EXPECTED      on the approved-changes list
    UNEXPLAINED   not approved -> possible compromise, investigate
    CORROBORATED  not approved AND a matching log entry was found

Fail-closed: a change is only ever EXPECTED when it is explicitly on
the approved list. Missing or empty logs never make a change look
safe; they only mean it stays UNEXPLAINED instead of CORROBORATED.

On top of per-edge verdicts, drift also reports *new reach to
tier-0*: principals that can now reach a tier-0 node (Domain Admins,
the domain object, Global Administrator, ...) but could not in the
golden snapshot. That is the "attack path" view of the same drift.

Input formats
-------------
approved_changes.json:
    {"approved_edges": [{"source": "...", "target": "...", "edge_type": "...",
                         "ticket": "CHG-001", "reason": "..."}],
     "approved_nodes": [{"id": "...", "ticket": "...", "reason": "..."}]}

logs.json (a list, exported from Event Viewer / Entra audit logs and
trimmed to these fields):
    [{"source": "windows", "event_id": 4728, "time": "...",
      "actor": "<who did it>", "target": "<account/object changed>",
      "object": "<optional: the group/role/app it was added to>",
      "details": "..."},

A log entry corroborates an edge when its type matches the edge type,
its "target" names one end of the edge, and (if it has an "object")
the object names the other end. Without "object" the match is looser,
so fill it in for group/role events when you export real logs.
     {"source": "entra", "operation": "Add member to role", ...}]
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import networkx as nx

from .models import Snapshot
from .snapshot import diff_snapshots, to_digraph


class DriftVerdict(str, Enum):
    EXPECTED = "EXPECTED"
    UNEXPLAINED = "UNEXPLAINED"
    CORROBORATED = "CORROBORATED"


# Which log entries count as evidence for which kind of graph change.
# Windows entries match on event_id, Entra entries match on operation.
EDGE_LOG_SIGNATURES: dict[str, dict[str, set]] = {
    # group membership added (global / local / universal security group)
    "MemberOf": {"windows": {4728, 4732, 4756}, "entra": {"Add member to group"}},
    # replication rights on the domain: granting them is an ACL change
    # (5136); using them for replication shows up as 4662
    "GetChanges": {"windows": {5136, 4662}, "entra": set()},
    "GetChangesAll": {"windows": {5136, 4662}, "entra": set()},
    "DCSync": {"windows": {5136, 4662}, "entra": set()},
    # ACL / permission changes on a directory object
    "GenericAll": {"windows": {5136}, "entra": set()},
    "GenericWrite": {"windows": {5136}, "entra": set()},
    "WriteDacl": {"windows": {5136}, "entra": set()},
    "WriteOwner": {"windows": {5136}, "entra": set()},
    "AddMember": {"windows": {5136}, "entra": set()},
    # Entra directory role assignment
    "HasRole": {"windows": set(), "entra": {"Add member to role"}},
    # new credential (secret / certificate) on an app or service principal
    "AddSecret": {"windows": set(), "entra": {"Add service principal credentials",
                                              "Update application - Certificates and secrets management"}},
    "HasCredential": {"windows": set(), "entra": {"Add service principal credentials",
                                                  "Update application - Certificates and secrets management"}},
}

NODE_LOG_SIGNATURES: dict[str, dict[str, set]] = {
    "ADUser": {"windows": {4720}, "entra": set()},
    "EntraUser": {"windows": set(), "entra": {"Add user"}},
    "EntraApp": {"windows": set(), "entra": {"Add application", "Add service principal"}},
}

# Node names treated as tier-0 even without a "tier0": true property.
DEFAULT_TIER0_NAMES = {
    "domain admins", "enterprise admins", "administrators",
    "global administrator", "privileged role administrator",
}


@dataclass
class ApprovedChanges:
    edges: dict[tuple[str, str, str], dict[str, Any]] = field(default_factory=dict)
    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass
class LogEntry:
    source: str            # "windows" or "entra"
    event_id: int | None
    operation: str | None
    time: str
    actor: str
    target: str
    object: str = ""
    details: str = ""

    def describe(self) -> str:
        what = f"event {self.event_id}" if self.event_id is not None else f'"{self.operation}"'
        obj = f" ({self.object})" if self.object else ""
        return f"{self.source} {what} at {self.time}: {self.actor} -> {self.target}{obj}"


@dataclass
class DriftFinding:
    kind: str                       # "edge" or "node"
    key: tuple                      # (source, target, edge_type) or (node_id,)
    label: str                      # human-readable form
    verdict: DriftVerdict
    approval: dict[str, Any] | None
    evidence: list[LogEntry]


@dataclass
class Tier0Reach:
    principal: str
    principal_name: str
    target: str
    target_name: str
    path: list[str]
    path_names: list[str]
    verdict: DriftVerdict           # worst verdict among the new edges on this path


@dataclass
class DriftReport:
    golden_label: str
    current_label: str
    findings: list[DriftFinding]
    removed_edges: list[tuple[str, str, str]]
    new_tier0_reach: list[Tier0Reach]
    logs_loaded: int

    def count(self, verdict: DriftVerdict) -> int:
        return sum(1 for f in self.findings if f.verdict == verdict)

    @property
    def suspicious(self) -> bool:
        return any(f.verdict != DriftVerdict.EXPECTED for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "golden": self.golden_label,
            "current": self.current_label,
            "logs_loaded": self.logs_loaded,
            "summary": {v.value: self.count(v) for v in DriftVerdict},
            "findings": [
                {
                    "kind": f.kind,
                    "change": f.label,
                    "verdict": f.verdict.value,
                    "approval": f.approval,
                    "evidence": [e.describe() for e in f.evidence],
                }
                for f in self.findings
            ],
            "new_tier0_reach": [
                {
                    "principal": r.principal_name,
                    "target": r.target_name,
                    "path": r.path_names,
                    "verdict": r.verdict.value,
                }
                for r in self.new_tier0_reach
            ],
            "removed_edges": [list(e) for e in self.removed_edges],
        }

    def to_markdown(self) -> str:
        lines = [
            "# PathProof drift report",
            "",
            f"- Golden snapshot: `{self.golden_label}`",
            f"- Current snapshot: `{self.current_label}`",
            f"- Log entries loaded: {self.logs_loaded}",
            "",
            "## Summary",
            "",
            "| Verdict | Count |",
            "|---|---|",
        ]
        for v in DriftVerdict:
            lines.append(f"| {v.value} | {self.count(v)} |")
        lines += ["", f"**Overall:** {'SUSPICIOUS DRIFT, investigate' if self.suspicious else 'no unexplained drift'}", ""]

        lines += ["## New reach to tier-0", ""]
        if not self.new_tier0_reach:
            lines.append("None.")
        else:
            lines += ["| Principal | Reaches | Path | Verdict |", "|---|---|---|---|"]
            for r in self.new_tier0_reach:
                lines.append(
                    f"| {r.principal_name} | {r.target_name} | {' -> '.join(r.path_names)} | {r.verdict.value} |"
                )
        lines.append("")

        lines += ["## Changes since golden snapshot", "",
                  "| Change | Verdict | Approval | Log evidence |", "|---|---|---|---|"]
        for f in self.findings:
            approval = f"{f.approval.get('ticket', '')} {f.approval.get('reason', '')}".strip() if f.approval else ""
            evidence = "<br>".join(e.describe() for e in f.evidence)
            lines.append(f"| {f.label} | {f.verdict.value} | {approval} | {evidence} |")
        lines.append("")

        lines += ["## Removed since golden snapshot (for review)", ""]
        if not self.removed_edges:
            lines.append("None.")
        else:
            for s, t, et in self.removed_edges:
                lines.append(f"- {s} -[{et}]-> {t}")
        lines.append("")
        return "\n".join(lines)


def load_approved(path: str | Path | None) -> ApprovedChanges:
    if path is None:
        return ApprovedChanges()
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    edges = {
        (e["source"], e["target"], e["edge_type"]): e
        for e in raw.get("approved_edges", [])
    }
    nodes = {n["id"]: n for n in raw.get("approved_nodes", [])}
    return ApprovedChanges(edges=edges, nodes=nodes)


def load_logs(path: str | Path | None) -> list[LogEntry]:
    if path is None:
        return []
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for r in raw:
        out.append(
            LogEntry(
                source=r["source"].lower(),
                event_id=int(r["event_id"]) if r.get("event_id") is not None else None,
                operation=r.get("operation"),
                time=r.get("time", ""),
                actor=r.get("actor", ""),
                target=r.get("target", ""),
                object=r.get("object", ""),
                details=r.get("details", ""),
            )
        )
    return out


def _names(snapshot: Snapshot, node_id: str) -> set[str]:
    """All the ways a log might refer to a node: its id and its name."""
    node = snapshot.node(node_id)
    out = {node_id.lower()}
    if node is not None:
        out.add(node.name.lower())
    return out


def _log_matches(entry: LogEntry, signature: dict[str, set]) -> bool:
    if entry.source == "windows":
        return entry.event_id in signature.get("windows", set())
    if entry.source == "entra":
        return entry.operation in signature.get("entra", set())
    return False


def _evidence_for_edge(edge: tuple[str, str, str], current: Snapshot, logs: list[LogEntry]) -> list[LogEntry]:
    source, target, edge_type = edge
    signature = EDGE_LOG_SIGNATURES.get(edge_type)
    if not signature:
        return []
    src_names = _names(current, source)
    dst_names = _names(current, target)
    out = []
    for e in logs:
        if not _log_matches(e, signature):
            continue
        tgt, obj = e.target.lower(), e.object.lower()
        if obj:
            ok = (tgt in src_names and obj in dst_names) or (tgt in dst_names and obj in src_names)
        else:
            ok = tgt in src_names or tgt in dst_names
        if ok:
            out.append(e)
    return out


def _evidence_for_node(node_id: str, current: Snapshot, logs: list[LogEntry]) -> list[LogEntry]:
    node = current.node(node_id)
    if node is None:
        return []
    signature = NODE_LOG_SIGNATURES.get(node.kind.value)
    if not signature:
        return []
    names = _names(current, node_id)
    return [e for e in logs if _log_matches(e, signature) and e.target.lower() in names]


def _verdict(approved: bool, evidence: list[LogEntry]) -> DriftVerdict:
    if approved:
        return DriftVerdict.EXPECTED
    return DriftVerdict.CORROBORATED if evidence else DriftVerdict.UNEXPLAINED


def tier0_nodes(snapshot: Snapshot) -> set[str]:
    out = set()
    for node_id, node in snapshot.nodes.items():
        if node.properties.get("tier0") is True or node.name.lower() in DEFAULT_TIER0_NAMES:
            out.add(node_id)
    return out


def _new_tier0_reach(
    golden: Snapshot,
    current: Snapshot,
    edge_verdicts: dict[tuple[str, str, str], DriftVerdict],
) -> list[Tier0Reach]:
    g_old = to_digraph(golden)
    g_new = to_digraph(current)
    targets = tier0_nodes(current)
    rank = {DriftVerdict.EXPECTED: 0, DriftVerdict.UNEXPLAINED: 1, DriftVerdict.CORROBORATED: 2}

    out = []
    for target in sorted(targets):
        reach_new = nx.ancestors(g_new, target)
        reach_old = nx.ancestors(g_old, target) if target in g_old else set()
        for principal in sorted(reach_new - reach_old - targets):
            path = nx.shortest_path(g_new, principal, target)
            hops = [
                (a, b, g_new.edges[a, b]["edge_type"]) for a, b in zip(path, path[1:])
            ]
            hop_verdicts = [edge_verdicts[h] for h in hops if h in edge_verdicts]
            verdict = max(hop_verdicts, key=rank.get) if hop_verdicts else DriftVerdict.EXPECTED
            out.append(
                Tier0Reach(
                    principal=principal,
                    principal_name=current.nodes[principal].name,
                    target=target,
                    target_name=current.nodes[target].name,
                    path=path,
                    path_names=[current.nodes[n].name for n in path],
                    verdict=verdict,
                )
            )
    return out


def detect_drift(
    golden: Snapshot,
    current: Snapshot,
    approved: ApprovedChanges | None = None,
    logs: list[LogEntry] | None = None,
) -> DriftReport:
    approved = approved or ApprovedChanges()
    logs = logs or []
    diff = diff_snapshots(golden, current)

    findings: list[DriftFinding] = []
    for node_id in sorted(diff.nodes_added):
        approval = approved.nodes.get(node_id)
        evidence = _evidence_for_node(node_id, current, logs)
        node = current.nodes[node_id]
        findings.append(
            DriftFinding(
                kind="node",
                key=(node_id,),
                label=f"new {node.kind.value} {node.name}",
                verdict=_verdict(approval is not None, evidence),
                approval=approval,
                evidence=evidence,
            )
        )

    edge_verdicts: dict[tuple[str, str, str], DriftVerdict] = {}
    for edge in diff.edges_added:
        approval = approved.edges.get(edge)
        evidence = _evidence_for_edge(edge, current, logs)
        verdict = _verdict(approval is not None, evidence)
        edge_verdicts[edge] = verdict
        s, t, et = edge
        findings.append(
            DriftFinding(
                kind="edge",
                key=edge,
                label=f"{current.nodes[s].name} -[{et}]-> {current.nodes[t].name}",
                verdict=verdict,
                approval=approval,
                evidence=evidence,
            )
        )

    return DriftReport(
        golden_label=golden.label,
        current_label=current.label,
        findings=findings,
        removed_edges=diff.edges_removed,
        new_tier0_reach=_new_tier0_reach(golden, current, edge_verdicts),
        logs_loaded=len(logs),
    )
