"""Core data types shared across PathProof.

Deliberately small and dependency-light (just stdlib + networkx), so
the whole prototype is easy to read and mark against the FYP
proposal's methodology section.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class NodeKind(str, Enum):
    """BloodHound-style principal kinds. Extend as your lab needs more."""

    AD_USER = "ADUser"
    AD_GROUP = "ADGroup"
    AD_COMPUTER = "ADComputer"
    AD_DOMAIN = "ADDomain"
    ENTRA_USER = "EntraUser"
    ENTRA_GROUP = "EntraGroup"
    ENTRA_APP = "EntraApp"
    ENTRA_ROLE = "EntraRole"
    ENTRA_TENANT = "EntraTenant"
    SYNC_ACCOUNT = "SyncAccount"
    OTHER = "Other"


@dataclass(frozen=True)
class Node:
    """A principal, resource, or tenant in the hybrid identity graph."""

    id: str
    kind: NodeKind
    name: str
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Edge:
    """A directed relationship (permission, membership, trust, sync link)."""

    source: str
    target: str
    edge_type: str  # e.g. "MemberOf", "GenericAll", "SyncedTo", "HasRole"
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass
class Snapshot:
    """One point-in-time capture of the hybrid identity graph.

    Mirrors what you'd get from a SharpHound + AzureHound collection
    ingested into BloodHound CE and then exported. `label` is usually
    "baseline" or "remediated"; `taken_at` defaults to now but should
    be set explicitly when loading a real collection so reports show
    accurate timestamps.
    """

    label: str
    nodes: dict[str, Node]
    edges: list[Edge]
    taken_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def node(self, node_id: str) -> Node | None:
        return self.nodes.get(node_id)


class PathStatus(str, Enum):
    OPEN = "open"               # exploitable
    CLOSED = "closed"           # no longer exploitable
    UNKNOWN = "unknown"         # could not be determined (e.g. nodes missing)


@dataclass
class ValidationResult:
    """The outcome of running one scenario's validator against one snapshot."""

    scenario_id: str
    snapshot_label: str
    status: PathStatus
    path: list[str] | None          # node-id chain, if one was found
    evidence: str                    # human-readable justification
    regression_ok: bool | None = None  # None = not checked in this run
