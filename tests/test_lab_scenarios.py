"""Real-lab scenarios: the S4 path closes when the GenericAll edge is
removed, the S2 path is independent, and the lab registry is wired."""

import json

from pathproof.graph_loader import load_snapshot
from pathproof.scenarios import LAB_SCENARIOS
from pathproof.scenarios.lab import LabS4DcsyncScenario, LabS2HybridScenario, LabSyncAcctDcsyncScenario

DOMAIN = "S-1-5-21-38848341-1673372901-754688594"


def _snap(tmp_path, name, edges):
    nodes = {}
    for s, t, _ in edges:
        for n in (s, t):
            nodes.setdefault(n, {"id": n, "kind": "Other", "name": n, "properties": {}})
    data = {
        "label": name,
        "taken_at": "2026-11-22T00:00:00+00:00",
        "nodes": list(nodes.values()),
        "edges": [{"source": s, "target": t, "edge_type": e} for s, t, e in edges],
    }
    p = tmp_path / f"{name}.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    return load_snapshot(p)


S4_EDGES = [
    (f"{DOMAIN}-1108", f"{DOMAIN}-1111", "GenericAll"),  # contractor01 -> svc-backup
    (f"{DOMAIN}-1111", DOMAIN, "DCSync"),                # svc-backup -> domain
]


def test_s4_open_then_closed_after_removing_genericall(tmp_path):
    s4 = LabS4DcsyncScenario()
    assert s4.graph_check(_snap(tmp_path, "baseline", S4_EDGES)) is not None
    assert s4.graph_check(_snap(tmp_path, "remediated", S4_EDGES[1:])) is None


def test_s2_path_found(tmp_path):
    s2 = LabS2HybridScenario()
    edges = [
        (f"{DOMAIN}-1110", f"{DOMAIN}-1113", "MemberOf"),
        (f"{DOMAIN}-1113", f"{DOMAIN}-1106", "ForceChangePassword"),
        (f"{DOMAIN}-1106", "FARIDCLOUD", "SyncedTo"),
        ("FARIDCLOUD", "FE930BE7-5E62-47DB-91AF-98C3A49A38B1", "HasRole"),
    ]
    assert s2.graph_check(_snap(tmp_path, "s2", edges)) is not None


def test_sync_account_open_then_closed(tmp_path):
    sync = LabSyncAcctDcsyncScenario()
    base = [(f"{DOMAIN}-1121", DOMAIN, "DCSync")]
    assert sync.graph_check(_snap(tmp_path, "sync_base", base)) is not None
    assert sync.graph_check(_snap(tmp_path, "sync_rem", S4_EDGES[1:])) is None


def test_lab_registry_has_three():
    assert len(LAB_SCENARIOS) == 3
