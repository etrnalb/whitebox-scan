import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from git_history import group_into_findings, is_git_repository, scan_history  # noqa: E402


def run(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True, text=True)


class GitHistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        run("git", "init", "-q", "-b", "main", cwd=self.root)
        run("git", "config", "user.email", "test@example.com", cwd=self.root)
        run("git", "config", "user.name", "Test", cwd=self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def commit(self, name, content, message):
        (self.root / name).write_text(content)
        run("git", "add", name, cwd=self.root)
        run("git", "commit", "-q", "-m", message, cwd=self.root)

    def test_not_a_git_repository_is_detected(self):
        with tempfile.TemporaryDirectory() as other:
            self.assertFalse(is_git_repository(Path(other)))
        self.assertTrue(is_git_repository(self.root))

    def test_secret_found_even_after_being_removed(self):
        self.commit("config.py", 'KEY = "AKIAIOSFODNN7EXAMPLE"\n', "add key")
        self.commit("config.py", 'KEY = os.environ["KEY"]\n', "remove key, oops too late")

        findings = group_into_findings(scan_history(self.root))
        self.assertEqual(len(findings), 1)
        self.assertIn("found in git history", findings[0].title)
        self.assertIn("AK", findings[0].evidence)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", findings[0].evidence)

    def test_placeholder_in_history_is_not_flagged(self):
        self.commit("config.py", 'KEY = "your_api_key_here_1234"\n', "add placeholder")
        self.assertEqual(scan_history(self.root), [])

    def test_clean_history_has_no_findings(self):
        self.commit("app.py", "print('hello')\n", "initial")
        self.assertEqual(scan_history(self.root), [])

    def test_same_secret_in_two_commits_is_one_finding_with_both_commits(self):
        self.commit("a.py", 'KEY = "AKIAIOSFODNN7EXAMPLE"\n', "first")
        self.commit("b.py", 'KEY2 = "AKIAIOSFODNN7EXAMPLE"\n', "second")
        findings = group_into_findings(scan_history(self.root))
        self.assertEqual(len(findings), 1)
        self.assertIn("2 commit(s)", findings[0].affected)


if __name__ == "__main__":
    unittest.main()
