"""Metrics and report generation.

Computes the evaluation metrics listed in the FYP proposal's Section
9 ("Evaluation Plan and Success Metrics") and renders them as a
Markdown report plus a plain dict (for feeding into a notebook or a
chart later).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from .models import PathStatus, Snapshot, ValidationResult
from .scenarios.base import ScenarioValidator


@dataclass
class GroundTruthEntry:
    """What you, the lab operator, know to be true about one planted path.

    `exploitable_in_baseline` / `closed_after_remediation` are the
    ANSWER KEY — set these when you design the lab scenario, not
    derived from PathProof's own output. This is what makes precision
    and recall calculable rather than estimated (proposal, Section 9).
    """

    scenario_id: str
    exploitable_in_baseline: bool
    closed_after_remediation: bool
    notes: str = ""


@dataclass
class ScenarioReportRow:
    scenario_id: str
    name: str
    baseline_result: ValidationResult
    remediated_result: ValidationResult
    ground_truth: GroundTruthEntry | None

    @property
    def closed(self) -> bool:
        return (
            self.baseline_result.status == PathStatus.OPEN
            and self.remediated_result.status == PathStatus.CLOSED
        )

    @property
    def correctly_identified(self) -> bool | None:
        """True/False against ground truth, or None if no ground truth given."""
        if self.ground_truth is None:
            return None
        baseline_match = (
            self.baseline_result.status == PathStatus.OPEN
        ) == self.ground_truth.exploitable_in_baseline
        remediated_match = (
            self.remediated_result.status == PathStatus.CLOSED
        ) == self.ground_truth.closed_after_remediation
        return baseline_match and remediated_match


@dataclass
class Report:
    generated_at: datetime
    baseline_label: str
    remediated_label: str
    rows: list[ScenarioReportRow] = field(default_factory=list)

    @property
    def closure_rate(self) -> float:
        """% of scenarios that were open in baseline and closed after remediation,
        among scenarios that were actually open in baseline."""
        opened = [r for r in self.rows if r.baseline_result.status == PathStatus.OPEN]
        if not opened:
            return 0.0
        closed = [r for r in opened if r.closed]
        return len(closed) / len(opened)

    @property
    def accuracy_vs_ground_truth(self) -> float | None:
        judged = [r for r in self.rows if r.correctly_identified is not None]
        if not judged:
            return None
        correct = [r for r in judged if r.correctly_identified]
        return len(correct) / len(judged)

    def to_dict(self) -> dict:
        return {
            "generated_at": self.generated_at.isoformat(),
            "baseline_label": self.baseline_label,
            "remediated_label": self.remediated_label,
            "closure_rate": self.closure_rate,
            "accuracy_vs_ground_truth": self.accuracy_vs_ground_truth,
            "scenarios": [
                {
                    "scenario_id": r.scenario_id,
                    "name": r.name,
                    "baseline_status": r.baseline_result.status.value,
                    "remediated_status": r.remediated_result.status.value,
                    "closed": r.closed,
                    "correctly_identified": r.correctly_identified,
                    "baseline_evidence": r.baseline_result.evidence,
                    "remediated_evidence": r.remediated_result.evidence,
                }
                for r in self.rows
            ],
        }

    def to_markdown(self) -> str:
        lines = [
            "# PathProof Report",
            "",
            f"Generated: {self.generated_at.isoformat()}",
            f"Baseline snapshot: `{self.baseline_label}`",
            f"Remediated snapshot: `{self.remediated_label}`",
            "",
            f"**Closure rate** (of paths open in baseline): {self.closure_rate:.0%}",
        ]
        if self.accuracy_vs_ground_truth is not None:
            lines.append(
                f"**Accuracy vs. ground truth**: {self.accuracy_vs_ground_truth:.0%}"
            )
        lines += ["", "| Scenario | Baseline | Remediated | Closed? | Matches ground truth? |",
                   "| --- | --- | --- | --- | --- |"]
        for r in self.rows:
            ok = "-" if r.correctly_identified is None else ("yes" if r.correctly_identified else "**no**")
            lines.append(
                f"| {r.name} | {r.baseline_result.status.value} "
                f"| {r.remediated_result.status.value} | {'yes' if r.closed else 'no'} | {ok} |"
            )
        lines.append("")
        lines.append("## Evidence")
        for r in self.rows:
            lines.append(f"### {r.name} (`{r.scenario_id}`)")
            lines.append(f"- Baseline: {r.baseline_result.evidence}")
            lines.append(f"- Remediated: {r.remediated_result.evidence}")
            if r.ground_truth and r.ground_truth.notes:
                lines.append(f"- Ground truth notes: {r.ground_truth.notes}")
            lines.append("")
        return "\n".join(lines)


def build_report(
    scenarios: list[ScenarioValidator],
    baseline: Snapshot,
    remediated: Snapshot,
    ground_truth: dict[str, GroundTruthEntry] | None = None,
    run_live: bool = False,
) -> Report:
    ground_truth = ground_truth or {}
    rows = []
    for scenario in scenarios:
        baseline_result = scenario.evaluate(baseline, run_live=run_live)
        remediated_result = scenario.evaluate(remediated, run_live=run_live)
        rows.append(
            ScenarioReportRow(
                scenario_id=scenario.scenario_id,
                name=scenario.name,
                baseline_result=baseline_result,
                remediated_result=remediated_result,
                ground_truth=ground_truth.get(scenario.scenario_id),
            )
        )
    return Report(
        generated_at=datetime.now(timezone.utc),
        baseline_label=baseline.label,
        remediated_label=remediated.label,
        rows=rows,
    )
