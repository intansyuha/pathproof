from pathlib import Path

import pytest

from pathproof.graph_loader import load_snapshot

SAMPLE_DATA = Path(__file__).parent.parent / "sample_data"


@pytest.fixture
def baseline_snapshot():
    return load_snapshot(SAMPLE_DATA / "baseline_graph.json")


@pytest.fixture
def remediated_snapshot():
    return load_snapshot(SAMPLE_DATA / "remediated_graph.json")


@pytest.fixture
def ground_truth_path():
    return SAMPLE_DATA / "ground_truth.json"
