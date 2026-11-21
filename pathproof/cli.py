"""Command-line entry point.

    python -m pathproof.cli diff \
        --baseline sample_data/baseline_graph.json \
        --remediated sample_data/remediated_graph.json \
        --ground-truth sample_data/ground_truth.json \
        --out report.md [--json report.json] [--live]

    python -m pathproof.cli drift \
        --golden sample_data/hijacked_helpdesk/golden_graph.json \
        --current sample_data/hijacked_helpdesk/current_graph.json \
        --approved sample_data/hijacked_helpdesk/approved_changes.json \
        --logs sample_data/hijacked_helpdesk/logs.json \
        --out drift_report.md [--json drift_report.json]

`--live` additionally runs each scenario's `live_validate` /
`check_regression` stubs, which require a connected lab (see each
scenario module's `# TODO(lab)` comments). Without `--live`, PathProof
reports purely on graph structure, which is enough to run end-to-end
against sample_data with no lab at all.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .drift import detect_drift, load_approved, load_logs
from .graph_loader import GraphLoadError, load_snapshot
from .report import GroundTruthEntry, build_report
from .scenarios import ALL_SCENARIOS, LAB_SCENARIOS
from . import pretty


def _load_ground_truth(path: str | None) -> dict[str, GroundTruthEntry]:
    if path is None:
        return {}
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    out = {}
    for scenario_id, entry in raw.items():
        out[scenario_id] = GroundTruthEntry(
            scenario_id=scenario_id,
            exploitable_in_baseline=entry["exploitable_in_baseline"],
            closed_after_remediation=entry["closed_after_remediation"],
            notes=entry.get("notes", ""),
        )
    return out


def cmd_diff(args: argparse.Namespace) -> int:
    try:
        baseline = load_snapshot(args.baseline)
        remediated = load_snapshot(args.remediated)
    except GraphLoadError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    ground_truth = _load_ground_truth(args.ground_truth)

    scenarios = LAB_SCENARIOS if getattr(args, "lab", False) else ALL_SCENARIOS
    report = build_report(
        scenarios=scenarios,
        baseline=baseline,
        remediated=remediated,
        ground_truth=ground_truth,
        run_live=args.live,
    )

    if getattr(args, "no_color", False):
        pretty.set_color(False)

    if args.out:
        Path(args.out).write_text(report.to_markdown(), encoding="utf-8")
    if args.json:
        Path(args.json).write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")

    if args.out or sys.stdout.isatty():
        print(pretty.render_diff(report))
        if args.out:
            print(pretty.dim(f"  markdown report → {args.out}"))
        if args.json:
            print(pretty.dim(f"  json report → {args.json}"))
    else:
        print(report.to_markdown())

    return 0


def cmd_drift(args: argparse.Namespace) -> int:
    try:
        golden = load_snapshot(args.golden)
        current = load_snapshot(args.current)
    except GraphLoadError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    report = detect_drift(
        golden=golden,
        current=current,
        approved=load_approved(args.approved),
        logs=load_logs(args.logs),
    )

    if getattr(args, "no_color", False):
        pretty.set_color(False)

    if args.out:
        Path(args.out).write_text(report.to_markdown(), encoding="utf-8")
    if args.json:
        Path(args.json).write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")

    if args.out or sys.stdout.isatty():
        print(pretty.render_drift(report))
        if args.out:
            print(pretty.dim(f"  markdown report → {args.out}"))
        if args.json:
            print(pretty.dim(f"  json report → {args.json}"))
    else:
        print(report.to_markdown())

    # exit code 2 = unexplained drift found, so scripts/schedulers can alert on it
    return 2 if report.suspicious else 0


def cmd_import(args: argparse.Namespace) -> int:
    from .bh_adapter import build_snapshot

    try:
        snap = build_snapshot(
            bloodhound=args.bloodhound,
            azurehound=args.azurehound,
            label=args.label,
            taken_at=args.taken_at,
        )
    except (ValueError, OSError, KeyError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    Path(args.out).write_text(json.dumps(snap, indent=1), encoding="utf-8")
    print(f"wrote {args.out}: {len(snap['nodes'])} nodes, {len(snap['edges'])} edges")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pathproof")
    sub = parser.add_subparsers(dest="command", required=True)

    diff_parser = sub.add_parser("diff", help="Compare a baseline and remediated snapshot")
    diff_parser.add_argument("--baseline", required=True, help="Path to baseline graph JSON")
    diff_parser.add_argument("--remediated", required=True, help="Path to remediated graph JSON")
    diff_parser.add_argument("--ground-truth", help="Path to ground-truth JSON (optional)")
    diff_parser.add_argument("--out", help="Write Markdown report here (default: stdout)")
    diff_parser.add_argument("--json", help="Also write a JSON report here")
    diff_parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    diff_parser.add_argument(
        "--lab",
        action="store_true",
        help="Use the real-lab scenarios (LAB_SCENARIOS, keyed to the built lab's real SIDs) instead of the sample scenarios",
    )
    diff_parser.add_argument(
        "--live",
        action="store_true",
        help="Run live_validate/check_regression against a connected lab (requires scenario stubs to be filled in)",
    )
    diff_parser.set_defaults(func=cmd_diff)

    drift_parser = sub.add_parser(
        "drift", help="Compare a trusted golden snapshot with the current one to spot a hijacked account"
    )
    drift_parser.add_argument("--golden", required=True, help="Path to the clean (golden) graph JSON")
    drift_parser.add_argument("--current", required=True, help="Path to the current graph JSON")
    drift_parser.add_argument("--approved", help="Path to approved_changes.json (optional; without it every change is UNEXPLAINED)")
    drift_parser.add_argument("--logs", help="Path to exported Windows/Entra log JSON (optional)")
    drift_parser.add_argument("--out", help="Write Markdown report here (default: stdout)")
    drift_parser.add_argument("--json", help="Also write a JSON report here")
    drift_parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    drift_parser.set_defaults(func=cmd_drift)

    import_parser = sub.add_parser(
        "import", help="Convert BloodHound CE zip and/or AzureHound JSON into a PathProof graph JSON"
    )
    import_parser.add_argument("--bloodhound", help="bloodhound-ce-python / SharpHound zip (or unzipped folder)")
    import_parser.add_argument("--azurehound", help="AzureHound output JSON")
    import_parser.add_argument("--label", default="snapshot", help='e.g. "golden" or "current"')
    import_parser.add_argument("--taken-at", help="ISO time of collection (default: now)")
    import_parser.add_argument("--out", required=True, help="Where to write the PathProof graph JSON")
    import_parser.set_defaults(func=cmd_import)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
