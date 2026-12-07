import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from findings import Finding, cap_evidence, sort_by_severity, to_toml  # noqa: E402


class FindingsTests(unittest.TestCase):
    def test_sort_by_severity(self):
        f = lambda sev: Finding(sev, "t", sev, "a", "d", "i", "e", "r")
        ordered = sort_by_severity([f("low"), f("critical"), f("medium")])
        self.assertEqual([x.severity for x in ordered], ["critical", "medium", "low"])

    def test_cap_evidence_truncates_long_lists(self):
        lines = [f"line {i}" for i in range(20)]
        capped = cap_evidence(lines, limit=5)
        self.assertEqual(capped.count("\n"), 5)  # 5 shown + the "...and N more" line
        self.assertIn("and 15 more", capped)

    def test_cap_evidence_leaves_short_lists_alone(self):
        self.assertEqual(cap_evidence(["a", "b"]), "a\nb")

    def test_toml_round_trips_through_tomllib(self):
        import tomllib

        engagement = {"client": "Acme", "title": "Review", "tester": "Me",
                      "dates": "today", "scope": ["."], "summary": "s"}
        findings = [Finding("F-1", "Title", "high", "affected", "desc", "impact",
                            "evidence", "fix", cve=("CVE-2024-1234",), cwe=("CWE-89",))]
        text = to_toml(engagement, findings)
        data = tomllib.loads(text)
        self.assertEqual(data["engagement"]["client"], "Acme")
        self.assertEqual(data["finding"][0]["cve"], ["CVE-2024-1234"])

    def test_toml_is_accepted_by_the_report_generator(self):
        """whitebox-scan's output is meant to feed straight into
        github.com/etrnalb/pentest-report-generator's report.py."""
        report_generator = Path.home() / "pentest-report-generator"
        if not (report_generator / "report.py").exists():
            self.skipTest("pentest-report-generator is not checked out next to this repo")
        sys.path.insert(0, str(report_generator))
        import report  # noqa: E402

        engagement = {"client": "Acme", "title": "Review", "tester": "Me",
                      "dates": "today", "scope": ["."], "summary": "s"}
        findings = [Finding("F-1", "Title", "high", "affected", "desc", "impact",
                            "evidence", "fix", cwe=("CWE-89",))]
        text = to_toml(engagement, findings)
        tmp_path = Path(self.id().replace(".", "_") + ".toml")
        tmp_path.write_text(text)
        try:
            loaded_engagement, loaded_findings = report.load(tmp_path)
            self.assertEqual(loaded_engagement["client"], "Acme")
            self.assertEqual(loaded_findings[0]["id"], "F-1")
        finally:
            tmp_path.unlink()


if __name__ == "__main__":
    unittest.main()
