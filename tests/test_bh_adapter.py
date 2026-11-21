import json
import zipfile
from pathlib import Path

import pytest

from pathproof.bh_adapter import build_snapshot
from pathproof.cli import main
from pathproof.graph_loader import load_snapshot
from pathproof.snapshot import path_exists

FIX = Path(__file__).parent / "fixtures"
BH_DIR = FIX / "bh_mini"
AZ = FIX / "azurehound_mini.json"


def _edges(snap):
    return {(e["source"], e["target"], e["edge_type"]) for e in snap["edges"]}


def test_ace_becomes_edge_from_principal_to_object():
    snap = build_snapshot(bloodhound=BH_DIR)
    assert ("S-1-5-21-1-1108", "S-1-5-21-1-1111", "GenericAll") in _edges(snap)


def test_group_members_become_memberof():
    snap = build_snapshot(bloodhound=BH_DIR)
    assert ("S-1-5-21-1-1110", "S-1-5-21-1-1113", "MemberOf") in _edges(snap)


def test_dcsync_needs_both_rights():
    edges = _edges(build_snapshot(bloodhound=BH_DIR))
    assert ("S-1-5-21-1-1111", "S-1-5-21-1", "DCSync") in edges
    # 1105 only has GetChanges -> no DCSync
    assert ("S-1-5-21-1-1105", "S-1-5-21-1", "DCSync") not in edges


def test_domain_is_tier0():
    snap = build_snapshot(bloodhound=BH_DIR)
    domain = [n for n in snap["nodes"] if n["id"] == "S-1-5-21-1"][0]
    assert domain["properties"]["tier0"] is True


def test_azurehound_sync_role_and_owner_edges():
    edges = _edges(build_snapshot(bloodhound=BH_DIR, azurehound=AZ))
    assert ("S-1-5-21-1-1106", "U-FARID", "SyncedTo") in edges
    assert ("U-FARID", "R-USERADMIN", "HasRole") in edges
    assert ("U-FARID", "APP-OBJ", "Owns") in edges


def test_app_credential_count_recorded():
    snap = build_snapshot(azurehound=AZ)
    app = [n for n in snap["nodes"] if n["id"] == "APP-OBJ"][0]
    assert app["properties"]["credential_count"] == 1


def test_hybrid_path_end_to_end(tmp_path):
    """helpdesk01 -> Helpdesk-Team -> reset farid -> synced cloud farid -> User Administrator."""
    out = tmp_path / "g.json"
    out.write_text(json.dumps(build_snapshot(bloodhound=BH_DIR, azurehound=AZ, label="golden")))
    snap = load_snapshot(out)
    assert path_exists(snap, "S-1-5-21-1-1110", "R-USERADMIN") == [
        "S-1-5-21-1-1110", "S-1-5-21-1-1113", "S-1-5-21-1-1106", "U-FARID", "R-USERADMIN"
    ]


def test_reads_zip_same_as_folder(tmp_path):
    z = tmp_path / "bh.zip"
    with zipfile.ZipFile(z, "w") as zf:
        for f in BH_DIR.glob("*.json"):
            zf.write(f, f.name)
    assert _edges(build_snapshot(bloodhound=z)) == _edges(build_snapshot(bloodhound=BH_DIR))


def test_needs_at_least_one_input():
    with pytest.raises(ValueError):
        build_snapshot()


def test_cli_import_then_drift(tmp_path):
    golden = tmp_path / "golden.json"
    assert main(["import", "--bloodhound", str(BH_DIR), "--azurehound", str(AZ),
                 "--label", "golden", "--out", str(golden)]) == 0
    # same lab, nothing changed -> no drift, exit 0
    assert main(["drift", "--golden", str(golden), "--current", str(golden),
                 "--out", str(tmp_path / "d.md")]) == 0
