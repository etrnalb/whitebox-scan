"""Scans a git repository's full commit history for secrets, including ones
that were later "removed" in a newer commit - deleting a line doesn't delete
it from history, so the old secret is still sitting there for anyone to see.

This only runs the secret-detection rules (rules.py entries whose id starts
with "secret-"); it isn't trying to find injection bugs in old code.
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from findings import Finding, cap_evidence
from rules import PLACEHOLDER, RULES

SECRET_RULES = [r for r in RULES if r.id.startswith("secret-")]
_COMMIT_RE = re.compile(r"^commit ([0-9a-f]{40})")
_NEW_FILE_RE = re.compile(r"^\+\+\+ b/(.+)$")


@dataclass
class HistoryHit:
    rule_id: str
    title: str
    severity: str
    cwe: tuple
    commit: str
    path: str
    snippet: str


def _redact(line: str, match, rule) -> str:
    secret = match.group(rule.literal_group) if rule.literal_group is not None else match.group(0)
    masked = secret if len(secret) <= 6 else f"{secret[:2]}…redacted…{secret[-2:]}"
    return line.strip().replace(secret, masked)[:160]


def _scan_added_line(line: str, commit: str, path: str) -> list[HistoryHit]:
    hits = []
    for rule in SECRET_RULES:
        for match in rule.pattern.finditer(line):
            if rule.literal_group is not None:
                literal = match.group(rule.literal_group)
                if len(literal) < 6 or PLACEHOLDER.match(literal):
                    continue
            hits.append(HistoryHit(rule.id, rule.title, rule.severity, rule.cwe,
                                     commit, path, _redact(line, match, rule)))
    return hits


def is_git_repository(root: Path) -> bool:
    return (root / ".git").is_dir()


def scan_history(root: Path) -> list[HistoryHit]:
    """Runs `git log --all -p` once and scans every added line. Can be slow on a
    very large or long-lived repository; there is no way around reading the
    whole history if the goal is to find secrets anywhere in it.
    """
    result = subprocess.run(
        ["git", "-C", str(root), "log", "--all", "-p", "--no-color", "--unified=0"],
        capture_output=True, text=True, errors="ignore", check=False,
    )
    if result.returncode != 0:
        return []

    hits = []
    commit = "unknown"
    path = "unknown"
    for line in result.stdout.splitlines():
        commit_match = _COMMIT_RE.match(line)
        if commit_match:
            commit = commit_match.group(1)
            continue
        file_match = _NEW_FILE_RE.match(line)
        if file_match:
            path = file_match.group(1)
            continue
        if line.startswith("+") and not line.startswith("+++"):
            hits.extend(_scan_added_line(line[1:], commit, path))
    return hits


def group_into_findings(hits: list[HistoryHit]) -> list[Finding]:
    by_rule: dict[str, list[HistoryHit]] = {}
    for hit in hits:
        by_rule.setdefault(hit.rule_id, []).append(hit)

    findings = []
    for rule_id, group in by_rule.items():
        first = group[0]
        commits = sorted({h.commit[:8] for h in group})
        evidence = cap_evidence([f"commit {h.commit[:8]} ({h.path}): {h.snippet}" for h in group])
        findings.append(Finding(
            id=f"HIST-{rule_id}",
            title=f"{first.title}, found in git history",
            severity=first.severity,
            affected=f"{len(commits)} commit(s): " + ", ".join(commits[:8]) +
                     (f" (+{len(commits) - 8} more)" if len(commits) > 8 else ""),
            description="A secret matching this pattern was added in at least one commit. "
                        "Even if a later commit removed it, it is still readable in the "
                        "repository's history by anyone who can clone it.",
            impact="Anyone with read access to the repository's history, not just its "
                   "current files, can obtain this credential.",
            evidence=evidence,
            remediation="Rotate the credential immediately; removing it from a future commit "
                        "does not undo the exposure. To remove it from history itself, rewrite "
                        "history with a tool such as git filter-repo or BFG Repo-Cleaner, then "
                        "have everyone with a clone re-clone, and force-push the result.",
            cwe=first.cwe,
        ))
    return findings
