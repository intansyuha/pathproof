"""Colored terminal output for PathProof, in the spirit of ffuf/gobuster.

Pure ANSI escape codes, no dependencies. Colors switch off automatically
when stdout is not a terminal, or when NO_COLOR / --no-color is set, so
piping to a file or a test stays plain text.

Nothing here changes what the Markdown/JSON reports contain — it only
prints a friendlier summary to the screen alongside them.
"""

from __future__ import annotations

import os
import sys

__version__ = "0.1"

_ENABLED = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def set_color(enabled: bool) -> None:
    global _ENABLED
    _ENABLED = enabled


def _c(code: str, text: str) -> str:
    if not _ENABLED:
        return text
    return f"\033[{code}m{text}\033[0m"


def bold(t: str) -> str: return _c("1", t)
def dim(t: str) -> str: return _c("2", t)
def red(t: str) -> str: return _c("31", t)
def green(t: str) -> str: return _c("32", t)
def yellow(t: str) -> str: return _c("33", t)
def blue(t: str) -> str: return _c("34", t)
def magenta(t: str) -> str: return _c("35", t)
def cyan(t: str) -> str: return _c("36", t)


# figlet "slant" — baked in so there's no runtime dependency
_LOGO = r"""
    ____        __  __    ____                   ____
   / __ \____ _/ /_/ /_  / __ \_________  ____  / __/
  / /_/ / __ `/ __/ __ \/ /_/ / ___/ __ \/ __ \/ /_
 / ____/ /_/ / /_/ / / / ____/ /  / /_/ / /_/ / __/
/_/    \__,_/\__/_/ /_/_/   /_/   \____/\____/_/
"""


def banner() -> str:
    logo = "\n".join(cyan(bold(ln)) for ln in _LOGO.strip("\n").split("\n"))
    tagline = dim("  Attack-Path Closure Validator") + dim(f"   ·   v{__version__}")
    sub = dim("  Zero Trust remediation checks for hybrid AD / Entra ID")
    rule = dim("  " + "─" * 51)
    return "\n".join([logo, "", tagline, sub, dim("  by ") + cyan("intansyuha"), rule])


def info(text: str) -> str:
    return f"  {blue(bold('[*]'))} {text}"


def ok(text: str) -> str:
    return f"  {green(bold('[+]'))} {text}"


def warn(text: str) -> str:
    return f"  {red(bold('[!]'))} {text}"


def _kv(key: str, value: str) -> str:
    return f"  {dim(key.ljust(22))} {value}"


def _status(word: str) -> str:
    w = word.lower()
    if w == "open":
        return red(bold("OPEN"))
    if w == "closed":
        return green(bold("CLOSED"))
    return yellow(bold(word.upper()))


def render_diff(report) -> str:
    """Colored summary of a diff Report (see report.py)."""
    out = [banner(), ""]
    out.append(info(f"mode       {bold('diff')}  (remediation closure)"))
    out.append(info(f"baseline   {report.baseline_label}"))
    out.append(info(f"remediated {report.remediated_label}"))
    out.append(info(f"scenarios  {len(report.rows)}"))
    out.append("")

    for r in report.rows:
        base = _status(r.baseline_result.status.value)
        rem = _status(r.remediated_result.status.value)
        arrow = dim("→")
        if r.closed:
            line = ok(bold(r.name))
        elif r.remediated_result.status.value.lower() == "open":
            line = warn(bold(r.name))
        else:
            line = f"  {yellow(bold('[*]'))} {bold(r.name)}"
        out.append(line)
        gt = ""
        if r.correctly_identified is True:
            gt = green("✓ matches ground truth")
        elif r.correctly_identified is False:
            gt = red("✗ MISMATCH vs ground truth")
        out.append(f"        {base} {arrow} {rem}    {gt}".rstrip())

    out.append(dim("  " + "─" * 51))
    closure = f"{report.closure_rate:.0%}"
    out.append(info(f"closure rate       {bold(closure)}  {dim('(of paths open in baseline)')}"))
    if report.accuracy_vs_ground_truth is not None:
        acc = report.accuracy_vs_ground_truth
        acc_s = f"{acc:.0%}"
        acc_col = green if acc == 1.0 else (yellow if acc >= 0.5 else red)
        out.append(info(f"accuracy vs truth  {acc_col(bold(acc_s))}"))

    mism = [r for r in report.rows if r.correctly_identified is False]
    if mism:
        out.append(warn(bold("MISMATCH — check scenario / ground truth")))
    else:
        out.append(ok(bold("all verdicts match ground truth")))
    out.append("")
    return "\n".join(out)


def render_drift(report) -> str:
    """Colored summary of a DriftReport (see drift.py)."""
    from .drift import DriftVerdict

    out = [banner(), ""]
    out.append(info(f"mode     {bold('drift')}  (hijacked-account watch)"))
    out.append(info(f"golden   {report.golden_label}"))
    out.append(info(f"current  {report.current_label}"))
    out.append(info(f"logs     {report.logs_loaded}"))
    out.append("")

    color_for = {
        DriftVerdict.EXPECTED: green,
        DriftVerdict.CORROBORATED: red,
        DriftVerdict.UNEXPLAINED: red,
    }
    for v in DriftVerdict:
        n = report.count(v)
        col = color_for[v]
        tag = col(bold(v.value.ljust(12))) if n else dim(v.value.ljust(12))
        out.append(f"  {tag} {bold(str(n)) if n else dim('0')}")
    out.append("")

    if report.new_tier0_reach:
        out.append(warn(bold("NEW REACH TO TIER-0")))
        for r in report.new_tier0_reach:
            out.append(f"        {red('↳')} {bold(r.principal_name)} {dim('→')} {bold(r.target_name)}")
        out.append("")

    for f in report.findings:
        if f.verdict == DriftVerdict.EXPECTED:
            out.append(ok(f"{f.label}  {green(f.verdict.value)}"))
        else:
            out.append(warn(f"{f.label}  {red(f.verdict.value)}"))
        for e in f.evidence:
            out.append(f"        {dim('log:')} {dim(e.describe())}")
    if report.findings:
        out.append("")

    out.append(dim("  " + "─" * 51))
    if report.suspicious:
        out.append(warn(bold("SUSPICIOUS DRIFT — investigate")))
    else:
        out.append(ok(bold("no unexplained drift")))
    out.append("")
    return "\n".join(out)
