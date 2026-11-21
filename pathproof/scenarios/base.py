"""Shared interface every scenario module implements.

A scenario has two separate jobs, which the proposal's methodology
(Section 6, steps 3-4) deliberately keeps distinct:

1. `graph_check(snapshot)` — a GRAPH-ONLY check: does the attack path
   still exist structurally in this snapshot (via `path_exists`)?
   This runs on both baseline and remediated snapshots and is what
   BloodHound-style tools already give you.

2. `live_validate(snapshot)` — the SCRIPTED VALIDATION step the FYP
   proposal calls for: an actual attempt at the privileged action the
   path implies (e.g. "can I actually authenticate as this synced
   account?"), run against the live lab, not just the graph. This is
   what distinguishes PathProof from graph discovery alone — a path
   can exist in the graph but be blocked by a control the graph
   doesn't model (MFA, Conditional Access, a disabled account).

   In this prototype, `live_validate` is a STUB — it cannot reach your
   lab from here. Each scenario's stub documents exactly what the real
   check should do; fill it in once the lab (Weeks 2-4) is built.

3. `check_regression(snapshot)` — likewise a stub: whether the
   legitimate synthetic test user can still do their normal task.
   Fill in alongside `live_validate`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..models import PathStatus, Snapshot, ValidationResult


class ScenarioValidator(ABC):
    #: short, stable identifier used in reports (e.g. "scenario-1-sync-abuse")
    scenario_id: str
    #: human-readable name, matches the proposal's Section 8 table
    name: str
    #: MITRE ATT&CK technique id(s), for the report
    attack_techniques: list[str]

    @abstractmethod
    def graph_check(self, snapshot: Snapshot) -> list[str] | None:
        """Return the path (list of node ids) if it exists structurally
        in this snapshot's graph, else None.
        """
        raise NotImplementedError

    def live_validate(self, snapshot: Snapshot) -> tuple[bool, str]:
        """Attempt the scripted, lab-side validation step.

        Returns (succeeded, evidence_text). The default implementation
        is a stub that always returns "not run" — override per
        scenario once the lab exists. Kept as a normal (non-abstract)
        method so the prototype runs end-to-end on sample_data before
        any lab work is done.
        """
        return False, "live_validate not implemented (lab not yet connected — see scenario docstring)"

    def check_regression(self, snapshot: Snapshot) -> tuple[bool | None, str]:
        """Attempt the regression check (does the legitimate test user
        still work?). Returns (ok, evidence_text); ok=None means "not
        checked". Stub by default; override per scenario.
        """
        return None, "check_regression not implemented (lab not yet connected)"

    def evaluate(self, snapshot: Snapshot, run_live: bool = False) -> ValidationResult:
        """Produce a ValidationResult for this scenario against one snapshot.

        `run_live=False` (the default) does graph-only evaluation —
        safe to run against sample_data with no lab connected, and
        what the CLI uses unless --live is passed. `run_live=True`
        additionally calls `live_validate` / `check_regression`, which
        require a connected lab.
        """
        path = self.graph_check(snapshot)

        if path is None:
            return ValidationResult(
                scenario_id=self.scenario_id,
                snapshot_label=snapshot.label,
                status=PathStatus.CLOSED,
                path=None,
                evidence="No matching path found in graph.",
            )

        if not run_live:
            return ValidationResult(
                scenario_id=self.scenario_id,
                snapshot_label=snapshot.label,
                status=PathStatus.OPEN,
                path=path,
                evidence="Path found in graph (live validation skipped; run with --live once lab is connected).",
            )

        succeeded, evidence = self.live_validate(snapshot)
        regression_ok, regression_evidence = self.check_regression(snapshot)
        status = PathStatus.OPEN if succeeded else PathStatus.CLOSED
        return ValidationResult(
            scenario_id=self.scenario_id,
            snapshot_label=snapshot.label,
            status=status,
            path=path,
            evidence=f"{evidence} | regression: {regression_evidence}",
            regression_ok=regression_ok,
        )
