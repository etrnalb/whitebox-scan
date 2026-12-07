"""Scans source files for the regex patterns in rules.py and groups the hits
into one Finding per rule, across the whole tree.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from findings import Finding, cap_evidence
from rules import PLACEHOLDER, EXTENSIONS, Rule, matching_rules
from walk import iter_files

IMPACT_BY_CATEGORY = {
    "secret": "Anyone with read access to this code, or to its git history, can use this "
              "credential as if they were an authorized user or service.",
    "crypto": "Data protected this way is weaker than it looks and may be recoverable by "
              "an attacker with realistic resources.",
    "tls": "A network-level attacker can intercept or alter this connection without "
           "being detected.",
    "injection": "If any part of this input can be influenced by a user, an attacker "
                 "could run their own commands or queries instead of the intended ones.",
    "deserialization": "If the serialized data can be influenced by a user, loading it "
                        "can run arbitrary code chosen by the attacker.",
}


@dataclass
class Occurrence:
    rule: Rule
    path: str
    line: int
    snippet: str


def _category(rule_id: str) -> str:
    return rule_id.split("-", 1)[0]


def _redact(line: str, match, rule: Rule) -> str:
    line = line.strip()
    if _category(rule.id) != "secret":
        return line[:160]
    secret = match.group(rule.literal_group) if rule.literal_group is not None else match.group(0)
    masked = secret if len(secret) <= 6 else f"{secret[:2]}…redacted…{secret[-2:]}"
    return line.replace(secret, masked)[:160]


def scan_file(path: Path, root: Path) -> list[Occurrence]:
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    language = EXTENSIONS[path.suffix]
    lines = text.splitlines()
    rel = str(path.relative_to(root))
    occurrences = []
    for rule in matching_rules(language):
        for match in rule.pattern.finditer(text):
            if rule.literal_group is not None:
                literal = match.group(rule.literal_group)
                if len(literal) < 6 or PLACEHOLDER.match(literal):
                    continue
            line_no = text.count("\n", 0, match.start()) + 1
            line_text = lines[line_no - 1] if line_no <= len(lines) else match.group(0)
            occurrences.append(Occurrence(rule, rel, line_no, _redact(line_text, match, rule)))
    return occurrences


def scan_directory(root: Path) -> list[Occurrence]:
    occurrences = []
    for path in iter_files(root):
        if path.suffix in EXTENSIONS:
            occurrences.extend(scan_file(path, root))
    return occurrences


def group_into_findings(occurrences: list[Occurrence]) -> list[Finding]:
    by_rule: dict[str, list[Occurrence]] = {}
    for occ in occurrences:
        by_rule.setdefault(occ.rule.id, []).append(occ)

    findings = []
    for rule_id, group in by_rule.items():
        rule = group[0].rule
        locations = sorted({o.path for o in group})
        affected = ", ".join(locations[:5]) + (f" (+{len(locations) - 5} more files)"
                                                  if len(locations) > 5 else "")
        evidence = cap_evidence([f"{o.path}:{o.line}: {o.snippet}" for o in group])
        findings.append(Finding(
            id=f"CODE-{rule.id}", title=rule.title, severity=rule.severity, affected=affected,
            description=rule.description, impact=IMPACT_BY_CATEGORY[_category(rule.id)],
            evidence=evidence, remediation=rule.remediation, cwe=rule.cwe,
        ))
    return findings
