import matplotlib.pyplot as plt
import networkx as nx
from pathproof.graph_loader import load_snapshot
from pathproof.snapshot import to_digraph

for label, path in [("baseline", "sample_data/baseline_graph.json"),
                     ("remediated", "sample_data/remediated_graph.json")]:
    snap = load_snapshot(path)
    g = to_digraph(snap)
    pos = nx.spring_layout(g, seed=42)
    plt.figure(figsize=(12, 8))
    nx.draw(g, pos, with_labels=True, node_color="lightblue",
            node_size=1500, font_size=7, arrows=True)
    edge_labels = nx.get_edge_attributes(g, "edge_type")
    nx.draw_networkx_edge_labels(g, pos, edge_labels=edge_labels, font_size=6)
    plt.title(f"PathProof sample graph — {label}")
    plt.savefig(f"{label}_graph.png", dpi=150, bbox_inches="tight")
    print(f"saved {label}_graph.png")
