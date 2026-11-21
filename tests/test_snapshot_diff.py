from pathproof.snapshot import diff_snapshots, path_exists


def test_path_exists_in_baseline(baseline_snapshot):
    path = path_exists(
        baseline_snapshot,
        "s1-attacker",
        "s1-ga-role",
        edge_types={"HasCredentialAccessTo", "SyncedTo", "HasRole"},
    )
    assert path == ["s1-attacker", "s1-syncsvc-onprem", "s1-syncsvc-cloud", "s1-ga-role"]


def test_path_closed_in_remediated(remediated_snapshot):
    path = path_exists(
        remediated_snapshot,
        "s1-attacker",
        "s1-ga-role",
        edge_types={"HasCredentialAccessTo", "SyncedTo", "HasRole"},
    )
    assert path is None


def test_path_exists_returns_none_for_missing_node(baseline_snapshot):
    assert path_exists(baseline_snapshot, "s1-attacker", "does-not-exist") is None


def test_path_exists_respects_edge_type_filter(baseline_snapshot):
    # The path exists using the full edge-type set, but restricting to
    # just "SyncedTo" should not bridge HasCredentialAccessTo/HasRole hops.
    path = path_exists(
        baseline_snapshot, "s1-attacker", "s1-ga-role", edge_types={"SyncedTo"}
    )
    assert path is None


def test_diff_detects_removed_edges(baseline_snapshot, remediated_snapshot):
    diff = diff_snapshots(baseline_snapshot, remediated_snapshot)
    removed = {(e[0], e[1], e[2]) for e in diff.edges_removed}
    assert ("s1-syncsvc-cloud", "s1-ga-role", "HasRole") in removed
    assert ("s2-lowpriv-cloud-user", "s2-sensitive-group", "MemberOfDynamic") in removed
    assert ("s4-intermediate", "s4-domain-admins", "MemberOf") in removed
    # the legitimate, unrelated path should NOT show up as removed
    assert ("s2-legit-cloud-user", "s2-regular-group", "MemberOfDynamic") not in removed


def test_diff_no_nodes_removed_in_this_sample(baseline_snapshot, remediated_snapshot):
    diff = diff_snapshots(baseline_snapshot, remediated_snapshot)
    assert diff.nodes_removed == set()
    assert diff.nodes_added == set()
