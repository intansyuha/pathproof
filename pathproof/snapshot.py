"""Graph construction + before/after diffing for hybrid identity snapshots.

This module is intentionally generic: it knows nothing about specific
attack scenarios. Scenario modules (pathproof/scenarios/*) decide
*which* nodes/edge-types matter for a given attack path; this module
just answers "does a path exist between A and B along these edge
types, and did that change between two snapshots?"
"""

from __future__ import annotations

from dataclasses import dataclass

import networkx as nx

from .models import Snapshot


def to_digraph(snapshot: Snapshot, edge_types: set[str] | None = None) -> nx.DiGraph:
    """Build a networkx DiGraph from a Snapshot.

    If `edge_types` is given, only edges whose `edge_type` is in that
    set are included — this is how a scenario restricts the graph to
    just the relationship types relevant to its attack path (e.g.
    {"MemberOf", "GenericAll", "SyncedTo"} for an escalation chain).
    """
    g = nx.DiGraph()
    for node_id, node in snapshot.nodes.items():
        g.add_node(node_id, kind=node.kind, name=node.name, **node.properties)
    for edge in snapshot.edges:
        if edge_types is not None and edge.edge_type not in edge_types:
            continue
        g.add_edge(edge.source, edge.target, edge_type=edge.edge_type, **edge.properties)
    return g


def path_exists(
    snapshot: Snapshot,
    source: str,
    target: str,
    edge_types: set[str] | None = None,
) -> list[str] | None:
    """Return the shortest path (as a list of node ids) from source to
    target using only the given edge types, or None if unreachable.

    Returns None (rather than raising) if source or target are absent
    from the snapshot — a missing node is a valid "path closed"
    outcome (e.g. the account was disabled or deleted as part of
    remediation), not an error.
    """
    if source not in snapshot.nodes or target not in snapshot.nodes:
        return None
    g = to_digraph(snapshot, edge_types=edge_types)
    try:
        return nx.shortest_path(g, source=source, target=target)
    except (nx.NodeNotFound, nx.NetworkXNoPath):
        return None


@dataclass
class SnapshotDiff:
    """Structural diff between two snapshots: what nodes/edges changed."""

    baseline: Snapshot
    remediated: Snapshot
    nodes_removed: set[str]
    nodes_added: set[str]
    edges_removed: list[tuple[str, str, str]]  # (source, target, edge_type)
    edges_added: list[tuple[str, str, str]]


def diff_snapshots(baseline: Snapshot, remediated: Snapshot) -> SnapshotDiff:
    """Compute the structural diff between a baseline and a remediated snapshot.

    This is a general-purpose diff (useful for a human reviewing what
    remediation actually changed in the graph); scenario-specific
    closure checks in pathproof/scenarios/*.py use `path_exists`
    directly rather than this diff, since a scenario cares about one
    specific path, not every change in the graph.
    """
    base_nodes = set(baseline.nodes)
    rem_nodes = set(remediated.nodes)

    base_edges = {(e.source, e.target, e.edge_type) for e in baseline.edges}
    rem_edges = {(e.source, e.target, e.edge_type) for e in remediated.edges}

    return SnapshotDiff(
        baseline=baseline,
        remediated=remediated,
        nodes_removed=base_nodes - rem_nodes,
        nodes_added=rem_nodes - base_nodes,
        edges_removed=sorted(base_edges - rem_edges),
        edges_added=sorted(rem_edges - base_edges),
    )
