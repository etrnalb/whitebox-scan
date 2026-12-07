#!/usr/bin/env python3
"""White-box source code scanner: code patterns, dependency CVEs, and secrets
left in git history. Point it at a codebase you have full access to.

    python3 scan.py /path/to/project -o findings.toml

See README.md for what it checks, what it can't, and the usage terms that
apply to the dependency data it pulls from OSV.dev (osv.dev).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import dependencies
import git_history
import scanner
from findings import Finding, sort_by_severity, to_toml


def run_scan(root: Path, skip_dependencies: bool = False, skip_history: bool = False) -> list[Finding]:
    findings: list[Finding] = []

    occurrences = scanner.scan_directory(root)
    findings += scanner.group_into_findings(occurrences)

    if not skip_dependencies:
        packages = dependencies.collect_packages(root)
        if packages:
            try:
                findings += dependencies.check_packages(packages)
            except Exception as e:  # network/OSV problems shouldn't sink the whole scan
                print(f"warning: dependency check failed, skipping it ({e})", file=sys.stderr)

    if not skip_history:
        if git_history.is_git_repository(root):
            hits = git_history.scan_history(root)
            findings += git_history.group_into_findings(hits)
        else:
            print(f"note: {root} is not a git repository, skipping the history scan", file=sys.stderr)

    return sort_by_severity(findings)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("path", type=Path, help="codebase to scan")
    parser.add_argument("-o", "--output", type=Path, help="write a findings.toml for pentest-report-generator")
    parser.add_argument("--no-dependencies", action="store_true", help="skip the OSV.dev dependency check")
    parser.add_argument("--no-history", action="store_true", help="skip the git history scan")
    parser.add_argument("--client", default="Client", help="for the TOML engagement block")
    parser.add_argument("--title", default="White-Box Source Code Review")
    parser.add_argument("--tester", default="Tester")
    parser.add_argument("--dates", default="")
    args = parser.parse_args(argv)

    if not args.path.is_dir():
        print(f"{args.path} is not a directory", file=sys.stderr)
        return 1

    findings = run_scan(args.path, args.no_dependencies, args.no_history)

    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if s in counts)
    print(f"{len(findings)} finding(s){': ' + summary if summary else ''}")

    if args.output:
        engagement = {
            "sample": False, "client": args.client, "title": args.title, "tester": args.tester,
            "dates": args.dates or "(fill in)", "scope": [str(args.path.resolve())],
            "summary": "(fill in a human summary before sending this to anyone)",
        }
        args.output.write_text(to_toml(engagement, findings), encoding="utf-8")
        print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
