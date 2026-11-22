# PathProof

**Attack-path closure validator for hybrid Active Directory / Entra ID.**

PathProof answers a question BloodHound doesn't: *after you apply a
remediation, did the attack path actually close — and can you prove
it?* It reads the same collector output you already use
(BloodHound CE / SharpHound + AzureHound), turns it into a graph, and
checks specific attack paths **before vs after** a fix. It also watches
a known-clean lab for **unexpected drift** that signals a hijacked
account.

Built for a Final Year Project on hybrid-identity attack-path
validation and Zero Trust remediation verification.

```
baseline graph  ─┐
                  ├─►  diff  ─►  per-path verdict (OPEN → CLOSED?) + accuracy vs ground truth
remediated graph ─┘

golden graph  ─┐
                ├─►  drift ─►  new edges: EXPECTED / UNEXPLAINED / CORROBORATED + new reach to tier-0
current graph ─┘
```

## Install

```bash
git clone https://github.com/intansyuha/pathproof.git
cd pathproof
python -m venv .venv && source .venv/bin/activate
pip install -e .            # installs the `pathproof` command
pytest -q                   # 42 tests, runs on sample data, no lab needed
```

## Commands

PathProof has three subcommands. Output is colored in a terminal and
also written to Markdown/JSON with `--out` / `--json`.

### `import` — collector output → PathProof graph
Converts a BloodHound CE (`bloodhound-ce-python` / SharpHound) zip and
an AzureHound JSON into one graph file.

```bash
pathproof import \
  --bloodhound collections/golden/20261121_bloodhound.zip \
  --azurehound collections/golden/azurehound.json \
  --label golden --out golden_graph.json
```

### `diff` — did the remediation close the path?
Compares a baseline and a remediated graph, scenario by scenario, and
scores the verdicts against a ground-truth file.

```bash
pathproof diff \
  --baseline golden_graph.json \
  --remediated remediated_graph.json \
  --ground-truth sample_data/lab_ground_truth.json \
  --lab --out closure_report.md
```

```
    ____        __  __    ____                   ____
   / __ \____ _/ /_/ /_  / __ \_________  ____  / __/
  / /_/ / __ `/ __/ __ \/ /_/ / ___/ __ \/ __ \/ /_
 / ____/ /_/ / /_/ / / / ____/ /  / /_/ / /_/ / __/
/_/    \__,_/\__/_/ /_/_/   /_/   \____/\____/_/

  Attack-Path Closure Validator   ·   v0.1
  Zero Trust remediation checks for hybrid AD / Entra ID
  by intansyuha
  ───────────────────────────────────────────────────

  [*] mode       diff  (remediation closure)
  [*] baseline   golden
  [*] remediated remediated
  [*] scenarios  2

  [+] S4: AD ACL abuse to domain (DCSync)
        OPEN → CLOSED    ✓ matches ground truth
  [!] S2: helpdesk reset to cloud admin (hybrid)
        OPEN → OPEN      ✓ matches ground truth
  ───────────────────────────────────────────────────
  [*] closure rate       50%  (of paths open in baseline)
  [*] accuracy vs truth  100%
  [+] all verdicts match ground truth
```

`--lab` uses the real-lab scenarios (`pathproof/scenarios/lab.py`);
without it, `diff` uses the bundled sample scenarios.

### `drift` — did something change that nobody approved?
Compares a trusted **golden** snapshot with the **current** one, checks
each new edge against an approved-changes list, and looks for a
matching Windows/Entra log entry.

- **EXPECTED** — on the approved list
- **UNEXPLAINED** — not approved → possible compromise
- **CORROBORATED** — not approved *and* a matching log backs it up

It also flags principals that newly reach a tier-0 target (Domain
Admins, the domain, Global Administrator…). Exit code is `2` when
anything is UNEXPLAINED/CORROBORATED, `0` when clean — so it works in a
scheduled check.

```bash
pathproof drift \
  --golden golden_graph.json --current current_graph.json \
  --logs s5_logs.json --out drift_report.md
```

## Layout

```
pathproof/
├── bh_adapter.py      # BloodHound/AzureHound → PathProof graph (import)
├── graph_loader.py    # load a graph JSON into a Snapshot
├── snapshot.py        # diff + path-closure logic (networkx)
├── scenarios/
│   ├── base.py        # ScenarioValidator interface
│   ├── lab.py         # real-lab scenarios (S4, S2) — keyed to real SIDs
│   └── …              # bundled sample scenarios
├── drift.py           # golden-vs-current drift detection
├── report.py          # closure rate + accuracy vs ground truth
├── pretty.py          # colored terminal output
└── cli.py             # diff / drift / import
tests/                 # pytest, runs entirely on sample_data
sample_data/           # mock graphs + ground truth for demos and tests
```

## Status

Working today: `import`, `diff`, `drift`, scoring against ground truth,
and the colored CLI — all demonstrated end-to-end on a real hybrid lab.

Planned (FYP2): `live_validate` / `check_regression` — instead of only
checking the graph, actually attempt the privileged action (sign in as
the account, perform the reset) to confirm a path is *exploitable*, not
just present, and that legitimate access still works after a fix. These
are stubs today with `# TODO(lab)` markers.

## Notes for the write-up

- **Graph model**: `networkx.DiGraph`, the same shape BloodHound/Neo4j
  use — no novel graph model to justify.
- **Ground truth**: because the lab is controlled, `*_ground_truth.json`
  records exactly which paths were planted, which is what makes
  accuracy measurable rather than estimated.
- **Scenario separation**: each scenario is one module implementing the
  same `ScenarioValidator` interface, so adding or removing a scenario
  never touches the core diff/report logic.
