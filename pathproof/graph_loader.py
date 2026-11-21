"""Load a BloodHound-CE-style JSON export into a PathProof Snapshot.

PathProof does not talk to BloodHound's API directly in this
prototype — it reads a JSON export, which keeps the tool simple and
testable without a live Neo4j/BloodHound instance. The expected shape
is deliberately close to BloodHound CE's own ingest format so mapping
a real export onto it is a thin adapter, not a rewrite:

{
  "label": "baseline",
  "taken_at": "2026-11-03T09:00:00+00:00",   # optional, ISO 8601
  "nodes": [
    {"id": "S-1-5-21-...-1105", "kind": "ADUser", "name": "jdoe@lab.local",
     "properties": {"enabled": true}},
    ...
  ],
  "edges": [
    {"source": "S-1-5-21-...-1105", "target": "S-1-5-21-...-512",
     "edge_type": "MemberOf", "properties": {}},
    ...
  ]
}

For the real lab (Weeks 6-10 of the proposal's methodology), write a
small adapter here that reads BloodHound CE's own JSON/CSV export (or
queries its REST API) and produces nodes/edges in this shape — the
rest of PathProof does not need to change.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path as FilePath

from .models import Edge, Node, NodeKind, Snapshot


class GraphLoadError(ValueError):
    """Raised when a graph JSON file doesn't match the expected shape."""


def _parse_node(raw: dict) -> Node:
    try:
        kind = NodeKind(raw["kind"])
    except ValueError:
        kind = NodeKind.OTHER
    return Node(
        id=raw["id"],
        kind=kind,
        name=raw.get("name", raw["id"]),
        properties=raw.get("properties", {}),
    )


def _parse_edge(raw: dict) -> Edge:
    return Edge(
        source=raw["source"],
        target=raw["target"],
        edge_type=raw["edge_type"],
        properties=raw.get("properties", {}),
    )


def load_snapshot(path: str | FilePath) -> Snapshot:
    """Load one Snapshot from a JSON file on disk."""
    path = FilePath(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise GraphLoadError(f"{path} is not valid JSON: {exc}") from exc

    for required in ("nodes", "edges"):
        if required not in data:
            raise GraphLoadError(f"{path} is missing required key '{required}'")

    nodes = {n["id"]: _parse_node(n) for n in data["nodes"]}
    edges = [_parse_edge(e) for e in data["edges"]]

    for edge in edges:
        if edge.source not in nodes:
            raise GraphLoadError(f"{path}: edge references unknown source node {edge.source!r}")
        if edge.target not in nodes:
            raise GraphLoadError(f"{path}: edge references unknown target node {edge.target!r}")

    label = data.get("label", path.stem)
    taken_at = (
        datetime.fromisoformat(data["taken_at"])
        if "taken_at" in data
        else None
    )

    snapshot = Snapshot(label=label, nodes=nodes, edges=edges)
    if taken_at is not None:
        snapshot.taken_at = taken_at
    return snapshot
