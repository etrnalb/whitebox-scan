import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dependencies import Package, check_packages, collect_packages  # noqa: E402


class FakeResponse:
    def __init__(self, payload, ok=True):
        self._payload = payload
        self.ok = ok

    def json(self):
        return self._payload

    def raise_for_status(self):
        if not self.ok:
            raise RuntimeError("http error")


class FakeSession:
    """Answers /v1/querybatch with `batch_result`, and /v1/vulns/<id> from `vulns`."""

    def __init__(self, batch_result, vulns):
        self.batch_result = batch_result
        self.vulns = vulns
        self.posts = []
        self.gets = []

    def post(self, url, json, timeout=None):
        self.posts.append((url, json))
        return FakeResponse({"results": self.batch_result})

    def get(self, url, timeout=None):
        self.gets.append(url)
        vuln_id = url.rsplit("/", 1)[-1]
        return FakeResponse(self.vulns[vuln_id])


class DependencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_requirements_txt_parses_only_pinned_entries(self):
        (self.root / "requirements.txt").write_text(
            "requests==2.25.0\n"
            "flask>=2.0\n"  # unpinned, should be skipped
            "# a comment\n"
            "\n"
            "django[argon2]==4.1.0\n"
        )
        packages = collect_packages(self.root)
        self.assertEqual(
            sorted((p.ecosystem, p.name, p.version) for p in packages),
            [("PyPI", "django", "4.1.0"), ("PyPI", "requests", "2.25.0")],
        )

    def test_package_json_parses_only_exact_versions(self):
        (self.root / "package.json").write_text(json.dumps({
            "dependencies": {"lodash": "4.17.15", "express": "^4.18.0"},
            "devDependencies": {"jest": "29.0.0"},
        }))
        packages = collect_packages(self.root)
        self.assertEqual(
            sorted((p.ecosystem, p.name, p.version) for p in packages),
            [("npm", "jest", "29.0.0"), ("npm", "lodash", "4.17.15")],
        )

    def test_vulnerable_package_becomes_one_finding(self):
        packages = [Package("PyPI", "requests", "2.25.0", "requirements.txt")]
        batch_result = [{"vulns": [{"id": "GHSA-1", "modified": "x"}, {"id": "GHSA-2", "modified": "x"}]}]
        vulns = {
            "GHSA-1": {"id": "GHSA-1", "summary": "Credential leak", "aliases": ["CVE-2024-47081"],
                       "database_specific": {"severity": "MODERATE"}},
            "GHSA-2": {"id": "GHSA-2", "summary": "Something worse", "aliases": [],
                       "database_specific": {"severity": "CRITICAL"}},
        }
        findings = check_packages(packages, FakeSession(batch_result, vulns))
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.severity, "critical")  # the worse of the two
        self.assertEqual(f.cve, ("CVE-2024-47081",))
        self.assertIn("GHSA-1", f.evidence)
        self.assertIn("GHSA-2", f.evidence)

    def test_clean_package_produces_no_finding(self):
        packages = [Package("PyPI", "requests", "2.99.0", "requirements.txt")]
        findings = check_packages(packages, FakeSession([{"vulns": []}], {}))
        self.assertEqual(findings, [])

    def test_no_packages_means_no_network_call(self):
        class ExplodingSession:
            def post(self, *a, **k):
                raise AssertionError("should not be called")

        self.assertEqual(check_packages([], ExplodingSession()), [])


if __name__ == "__main__":
    unittest.main()
