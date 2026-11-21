import json

import pytest

from pathproof.graph_loader import GraphLoadError, load_snapshot


def test_loads_sample_baseline(baseline_snapshot):
    assert baseline_snapshot.label == "baseline"
    assert "s1-attacker" in baseline_snapshot.nodes
    assert len(baseline_snapshot.edges) > 0


def test_rejects_missing_nodes_key(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"edges": []}))
    with pytest.raises(GraphLoadError):
        load_snapshot(bad)


def test_rejects_dangling_edge(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(
        json.dumps(
            {
                "nodes": [{"id": "a", "kind": "ADUser", "name": "a"}],
                "edges": [{"source": "a", "target": "missing", "edge_type": "MemberOf"}],
            }
        )
    )
    with pytest.raises(GraphLoadError):
        load_snapshot(bad)


def test_rejects_invalid_json(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(GraphLoadError):
        load_snapshot(bad)
