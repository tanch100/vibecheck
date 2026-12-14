"""Command line entry point."""
import argparse
import json
import os
import sys

from . import __version__
from .rules import SEVERITY_ORDER
from .scanner import scan

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m",
          "dim": "\033[2m", "bold": "\033[1m", "green": "\033[32m", "reset": "\033[0m"}
ICONS = {"critical": "✖", "high": "▲", "medium": "●", "low": "·"}


def paint(text, color, on):
    return f"{COLORS[color]}{text}{COLORS['reset']}" if on else text


def render_text(report, color):
    out = []
    by_file = {}
    for f in report.findings:
        by_file.setdefault(f.file, []).append(f)
    for file, items in by_file.items():
        out.append(paint(file, "bold", color))
        for f in items:
            loc = f"L{f.line}" if f.line else "  "
            tag = paint(f"{ICONS[f.severity]} {f.severity:<8}", f.severity, color)
            out.append(f"  {tag} {loc:<6} {f.title}  {paint('[' + f.rule + ']', 'dim', color)}")
            if f.snippet:
                out.append(paint(f"           {f.snippet}", "dim", color))
            out.append(f"           → {f.fix}")
        out.append("")
    c = report.counts()
    summary = ", ".join(f"{c[s]} {s}" for s in SEVERITY_ORDER if c[s])
    grade_color = "green" if report.grade in "AB" else "medium" if report.grade == "C" else "critical"
    if not report.findings:
        out.append(paint("✔ No issues found. Ship it.", "green", color))
    out.append(f"Scanned {report.files_scanned} files · "
               f"Vibe score {paint(f'{report.score}/100 ({report.grade})', grade_color, color)}"
               + (f" · {summary}" if summary else ""))
    return "\n".join(out)


def render_prompt(report):
    """A ready-to-paste prompt that asks a coding agent to fix the findings."""
    if not report.findings:
        return "vibecheck found no issues. Nothing to fix."
    lines = [
        "You are reviewing my project before I ship it. An automated scan (vibecheck) found the issues",
        "below. Fix each one in place. Rules:",
        "- Do not remove features or change behaviour that isn't part of a finding.",
        "- Move secrets to environment variables, add them to .env.example (no real values), "
        "and tell me which keys I must rotate.",
        "- Where code was truncated by an AI (\"rest of code\" comments), write the missing code in full.",
        "- If a finding is a false positive, say why and leave the code alone.",
        "- When you're done, list every file you changed.",
        "",
        "## Findings",
        "",
    ]
    for i, f in enumerate(report.findings, 1):
        where = f"{f.file}:{f.line}" if f.line else f.file
        lines.append(f"{i}. [{f.severity.upper()}] {f.title} — `{where}`")
        if f.snippet:
            lines.append(f"   Code: `{f.snippet}`")
        lines.append(f"   Suggested fix: {f.fix}")
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="vibecheck",
        description="Catch the mistakes AI coding assistants leave behind before you ship.")
    p.add_argument("path", nargs="?", default=".", help="project folder (default: .)")
    fmt = p.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="print JSON")
    fmt.add_argument("--prompt", action="store_true",
                     help="print a fix-it prompt to paste into Claude Code, Cursor, etc.")
    p.add_argument("--fail-on", choices=SEVERITY_ORDER, default=None,
                   help="exit 1 if any finding is at this severity or worse (for CI)")
    p.add_argument("--min-severity", choices=SEVERITY_ORDER, default="low",
                   help="hide findings below this severity")
    p.add_argument("--ignore", action="append", default=[], metavar="GLOB",
                   help="skip paths matching GLOB (repeatable)")
    p.add_argument("--include-tests", action="store_true",
                   help="also apply code rules to tests, docs and examples (vendor keys are always checked)")
    p.add_argument("--no-color", action="store_true", help="disable colours")
    p.add_argument("--version", action="version", version=f"vibecheck {__version__}")
    args = p.parse_args(argv)

    if not os.path.isdir(args.path):
        print(f"vibecheck: not a directory: {args.path}", file=sys.stderr)
        return 2

    report = scan(args.path, args.ignore, args.include_tests)
    cutoff = SEVERITY_ORDER.index(args.min_severity)
    report.findings = [f for f in report.findings if SEVERITY_ORDER.index(f.severity) <= cutoff]

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    elif args.prompt:
        print(render_prompt(report))
    else:
        color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")
        print(render_text(report, color))

    if args.fail_on:
        limit = SEVERITY_ORDER.index(args.fail_on)
        if any(SEVERITY_ORDER.index(f.severity) <= limit for f in report.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
