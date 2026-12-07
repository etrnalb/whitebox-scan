import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scanner import group_into_findings, scan_directory  # noqa: E402


def write(root: Path, name: str, content: str) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self):
        return group_into_findings(scan_directory(self.root))

    def test_finds_hardcoded_aws_key(self):
        write(self.root, "app.py", 'KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        findings = self.scan()
        self.assertEqual([f.id for f in findings], ["CODE-secret-aws-access-key"])
        self.assertIn("AKIAIOSFODNN7EXAMPLE"[:2], findings[0].evidence)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", findings[0].evidence)  # redacted

    def test_placeholder_secret_is_not_flagged(self):
        write(self.root, "app.py", 'password = "your_password_here"\n')
        self.assertEqual(self.scan(), [])

    def test_real_looking_password_literal_is_flagged(self):
        write(self.root, "app.py", 'password = "tr0ub4dor&3xyz"\n')
        ids = [f.id for f in self.scan()]
        self.assertIn("CODE-secret-generic-literal", ids)

    def test_password_from_env_is_not_flagged(self):
        write(self.root, "app.py", "password = os.environ['DB_PASSWORD']\n")
        self.assertEqual(self.scan(), [])

    def test_sql_fstring_flagged_for_python_not_javascript(self):
        write(self.root, "app.py", 'cur.execute(f"SELECT * FROM users WHERE id={uid}")\n')
        write(self.root, "app.js", "db.query(`SELECT * FROM users WHERE id=${uid}`)\n")
        ids = [f.id for f in self.scan()]
        self.assertIn("CODE-injection-sql-python", ids)
        self.assertIn("CODE-injection-sql-js", ids)

    def test_parameterized_sql_is_not_flagged(self):
        write(self.root, "app.py", 'cur.execute("SELECT * FROM users WHERE id=%s", (uid,))\n')
        self.assertEqual(self.scan(), [])

    def test_shell_true_flagged(self):
        write(self.root, "app.py", "subprocess.run(cmd, shell=True)\n")
        self.assertIn("CODE-injection-shell-python", [f.id for f in self.scan()])

    def test_md5_flagged(self):
        write(self.root, "app.py", "h = hashlib.md5(data).hexdigest()\n")
        self.assertIn("CODE-crypto-weak-hash-python", [f.id for f in self.scan()])

    def test_verify_false_flagged(self):
        write(self.root, "app.py", "requests.get(url, verify=False)\n")
        self.assertIn("CODE-tls-verification-disabled-python", [f.id for f in self.scan()])

    def test_pickle_loads_flagged(self):
        write(self.root, "app.py", "obj = pickle.loads(data)\n")
        self.assertIn("CODE-deserialization-pickle", [f.id for f in self.scan()])

    def test_yaml_safe_load_is_not_flagged(self):
        write(self.root, "app.py", "obj = yaml.safe_load(data)\n")
        self.assertEqual(self.scan(), [])

    def test_yaml_load_without_safe_loader_flagged(self):
        write(self.root, "app.py", "obj = yaml.load(data)\n")
        self.assertIn("CODE-deserialization-yaml", [f.id for f in self.scan()])

    def test_same_rule_across_files_becomes_one_finding(self):
        write(self.root, "a.py", 'KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        write(self.root, "b.py", 'KEY2 = "AKIAIOSFODNN7EXAMPLE"\n')
        findings = self.scan()
        self.assertEqual(len(findings), 1)
        self.assertIn("a.py", findings[0].affected)
        self.assertIn("b.py", findings[0].affected)

    def test_ignored_directories_are_skipped(self):
        write(self.root, "node_modules/pkg/index.js", 'eval("1")\n')
        write(self.root, "venv/lib/site.py", "eval('1')\n")
        write(self.root, ".git/hooks/fake.py", "eval('1')\n")
        self.assertEqual(self.scan(), [])

    def test_unknown_extension_is_ignored(self):
        write(self.root, "notes.txt", 'KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        self.assertEqual(self.scan(), [])


if __name__ == "__main__":
    unittest.main()
