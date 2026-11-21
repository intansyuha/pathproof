# PathProof

A prototype for **verifying remediation of hybrid Active Directory /
Entra ID identity attack paths** — built for an FYP (Final Year
Project) on hybrid identity attack-path validation.

PathProof does **not** replace BloodHound. It treats a BloodHound
CE-style graph export (nodes + edges, from SharpHound/AzureHound) as
its input, and adds the layer BloodHound doesn't provide out of the
box: **automated, repeatable confirmation that a specific attack path
is closed after remediation, without breaking legitimate access.**

```
baseline graph snapshot  ─┐
                           ├─> diff + per-path validation ─> report
remediated graph snapshot ─┘        (closed / still open /
                                      regression detected)
```

## What's here

```
pathproof/
├── pathproof/
│   ├── models.py          # Graph, Node, Edge, Snapshot, ValidationResult
│   ├── graph_loader.py    # load a BloodHound-CE-style JSON export
│   ├── snapshot.py        # before/after diff + path-closure logic
│   ├── scenarios/         # one module per attack scenario (see proposal §8)
│   │   ├── base.py
│   │   ├── entra_connect_sync.py
│   │   ├── attribute_escalation.py
│   │   ├── hard_soft_match.py
│   │   └── ad_acl_abuse.py
│   ├── drift.py           # golden vs current drift detection (hijacked account)
│   ├── report.py          # metrics (precision/recall, closure rate, regression)
│   └── cli.py             # `python -m pathproof.cli ...`
├── tests/                 # pytest, runs entirely on sample_data — no lab needed
├── sample_data/           # mock baseline/remediated graphs + ground truth
└── requirements.txt
```

## Status

This is a **skeleton you build on during FYP1**, not a finished tool.
The graph-loading, diffing, and reporting logic works today against
mock JSON data (see `sample_data/` and `tests/`). The four scenario
modules currently contain **stub validation logic** with clear
`# TODO(lab)` markers — that's where you plug in the real,
lab-specific checks (an LDAP query, a Graph API call, an attempted
sign-in) once your hybrid lab (see `lab_setup_guide.md`) is built.

## Quickstart

```bash
cd pathproof
pip install -r requirements.txt
pytest                      # runs against sample_data, no lab required

python -m pathproof.cli diff \
    --baseline sample_data/baseline_graph.json \
    --remediated sample_data/remediated_graph.json \
    --ground-truth sample_data/ground_truth.json \
    --out report.md
```

## Drift mode: spotting a hijacked account

`diff` asks "did the fix close the path?". `drift` asks "did something
change that nobody approved?". It compares a trusted **golden**
snapshot (lab known clean) with the **current** one, checks each new
node/edge against `approved_changes.json`, and looks for a matching
Windows/Entra log entry:

- **EXPECTED**: on the approved list
- **UNEXPLAINED**: not approved, so possible compromise
- **CORROBORATED**: not approved, and a matching log backs it up

It also lists principals that newly reach a tier-0 node (Domain
Admins, the domain, Global Administrator, ...). Exit code is 2 when
anything is UNEXPLAINED or CORROBORATED, 0 when clean.

```bash
python -m pathproof.cli drift \
    --golden sample_data/hijacked_helpdesk/golden_graph.json \
    --current sample_data/hijacked_helpdesk/current_graph.json \
    --approved sample_data/hijacked_helpdesk/approved_changes.json \
    --logs sample_data/hijacked_helpdesk/logs.json \
    --out drift_report.md
```

`sample_data/hijacked_helpdesk/` is fake demo data (see its README).

## Where real data comes in later

Once your lab is built (see `lab_setup_guide.md`):

1. Run SharpHound against `lab.local` and AzureHound against your
   Entra ID tenant.
2. Ingest both into BloodHound CE.
3. Export the ingested graph as JSON (BloodHound CE supports a raw
   data export; the shape your loader expects is documented in
   `pathproof/graph_loader.py`) **before** applying a fix — that's
   your baseline snapshot.
4. Apply the fix, re-collect, re-export — that's your remediated
   snapshot.
5. Fill in each scenario's `# TODO(lab)` validation step with the
   actual check (see the docstring in each scenario module for what
   it should confirm).
6. Run `pathproof diff` on the two snapshots to get your report.

## Design notes for the write-up

- **Graph representation**: `networkx.DiGraph`, matching what
  BloodHound/Neo4j already use internally — no need to justify a
  novel graph model in your proposal.
- **Ground truth**: because you control the lab, `ground_truth.json`
  records exactly which paths you planted. This is what makes
  precision/recall calculable (see `pathproof/report.py`), rather than
  estimated.
- **Scenario separation**: each scenario is its own module implementing
  the same `ScenarioValidator` interface (`pathproof/scenarios/base.py`),
  so adding/removing a scenario (e.g. if Week 1–2 feasibility testing
  rules one out) doesn't touch the core diff/report logic.
