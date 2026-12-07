"""Checks pinned dependency versions against OSV.dev (https://osv.dev), a free,
keyless public vulnerability database covering PyPI, npm and other ecosystems.

Only exactly-pinned versions can be checked (requirements.txt's "=="; a bare
x.y.z in package.json). A range like ">=1.0" or "^1.2.3" doesn't say which
version is actually installed, so it's skipped; this is a real limitation,
not a shortcut, documented in README.md.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

import requests

from findings import Finding, cap_evidence
from walk import iter_files

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{}"
_SEVERITY_WORD = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium",
                   "MEDIUM": "medium", "LOW": "low"}
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_PINNED_REQUIREMENT = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.\-+]+)$")


@dataclass(frozen=True)
class Package:
    ecosystem: str  # "PyPI" or "npm", OSV's own names
    name: str
    version: str
    source: str  # the file it came from, for the finding's evidence


def find_dependency_files(root: Path) -> list[Path]:
    return [p for p in iter_files(root) if p.name == "package.json" or
            re.fullmatch(r"requirements.*\.txt", p.name)]


def parse_requirements(path: Path, root: Path) -> list[Package]:
    packages = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    source = str(path.relative_to(root))
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        match = _PINNED_REQUIREMENT.match(line)
        if match:
            packages.append(Package("PyPI", match.group(1), match.group(2), source))
    return packages


def parse_package_json(path: Path, root: Path) -> list[Package]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except ValueError:
        return []
    source = str(path.relative_to(root))
    packages = []
    for section in ("dependencies", "devDependencies"):
        for name, version in (data.get(section) or {}).items():
            if re.fullmatch(r"\d+\.\d+\.\d+", version):
                packages.append(Package("npm", name, version, source))
    return packages


def collect_packages(root: Path) -> list[Package]:
    packages = []
    for path in find_dependency_files(root):
        if path.name == "package.json":
            packages.extend(parse_package_json(path, root))
        else:
            packages.extend(parse_requirements(path, root))
    return packages


def _vuln_severity(vuln: dict) -> str:
    word = vuln.get("database_specific", {}).get("severity")
    return _SEVERITY_WORD.get(word, "medium")


def _vuln_cves(vuln: dict) -> list[str]:
    return [a for a in vuln.get("aliases", []) if _CVE_RE.match(a)]


def check_packages(packages: list[Package], session: requests.Session | None = None) -> list[Finding]:
    """One Finding per vulnerable package, folding all of that package's OSV hits together."""
    if not packages:
        return []
    session = session or requests.Session()
    queries = [{"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}
               for p in packages]
    response = session.post(OSV_BATCH_URL, json={"queries": queries}, timeout=30)
    response.raise_for_status()
    results = response.json().get("results", [])

    ids = sorted({v["id"] for r in results for v in r.get("vulns", [])})
    details = {}
    for vid in ids:
        resp = session.get(OSV_VULN_URL.format(vid), timeout=30)
        if resp.ok:
            details[vid] = resp.json()

    findings = []
    for package, result in zip(packages, results):
        hits = [details[v["id"]] for v in result.get("vulns", []) if v["id"] in details]
        if not hits:
            continue
        severity = min((_vuln_severity(v) for v in hits), key=_SEVERITY_RANK.get)
        cves = sorted({cve for v in hits for cve in _vuln_cves(v)})
        lines = [f"{v['id']} ({_vuln_severity(v)}): {v.get('summary', 'no summary given')}"
                 for v in hits]
        slug = re.sub(r"[^A-Za-z0-9]+", "-", f"{package.ecosystem}-{package.name}").strip("-").lower()
        findings.append(Finding(
            id=f"DEP-{slug}",
            title=f"{package.name} {package.version} has known vulnerabilities",
            severity=severity,
            affected=f"{package.name} {package.version} ({package.ecosystem}, from {package.source})",
            description=f"OSV.dev lists {len(hits)} known vulnerabilit{'y' if len(hits) == 1 else 'ies'} "
                        f"for {package.name} {package.version}.",
            impact="Depending on the specific vulnerability, this can range from limited "
                   "information disclosure to full remote code execution; see the summaries below.",
            evidence=cap_evidence(lines),
            remediation=f"Upgrade {package.name} past the affected version(s). Check each listed "
                        f"ID at https://osv.dev/ for the fixed version.",
            cve=tuple(cves),
        ))
    return findings
