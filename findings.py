"""A Finding is the common output shape for all three checks (code patterns,
dependencies, git history), and the TOML it writes matches the findings-file
schema used by github.com/etrnalb/pentest-report-generator, so this tool's
output can be rendered straight into a client report by that one.
"""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ["critical", "high", "medium", "low", "info"]
MAX_EVIDENCE_LINES = 15


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    affected: str
    description: str
    impact: str
    evidence: str
    remediation: str
    cve: tuple[str, ...] = field(default_factory=tuple)
    cwe: tuple[str, ...] = field(default_factory=tuple)

    def as_dict(self) -> dict:
        d = {
            "id": self.id, "title": self.title, "severity": self.severity,
            "affected": self.affected, "description": self.description,
            "impact": self.impact, "evidence": self.evidence, "remediation": self.remediation,
        }
        if self.cve:
            d["cve"] = list(self.cve)
        if self.cwe:
            d["cwe"] = list(self.cwe)
        return d


def sort_by_severity(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: SEVERITIES.index(f.severity))


def cap_evidence(lines: list[str], limit: int = MAX_EVIDENCE_LINES) -> str:
    if len(lines) > limit:
        shown = lines[:limit]
        shown.append(f"... and {len(lines) - limit} more occurrence(s), not shown.")
        return "\n".join(shown)
    return "\n".join(lines)


def to_toml(engagement: dict, findings: list[Finding]) -> str:
    """Build a findings file that pentest-report-generator's report.py can read directly.

    engagement must provide at least client, title, tester, dates and scope; see
    pentest-report-generator's README for the full schema (it has no retest fields,
    so this always produces an *initial* report's worth of findings).
    """
    import tomli_w

    document = {"engagement": dict(engagement),
                "finding": [f.as_dict() for f in sort_by_severity(findings)]}
    return tomli_w.dumps(document)
