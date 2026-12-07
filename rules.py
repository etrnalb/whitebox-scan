"""Regex-based checks for common issues in Python and JavaScript/TypeScript source.

These are pattern heuristics, not real taint analysis: they can miss real bugs and
flag safe code that merely looks risky. Treat every hit as something to look at by
eye, not a confirmed finding. See README.md for what this does and does not catch.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

EXTENSIONS = {".py": "python", ".js": "javascript", ".jsx": "javascript",
              ".ts": "javascript", ".tsx": "javascript"}

# Literal values that are clearly not real secrets, so a match on one is skipped.
PLACEHOLDER = re.compile(
    r"^\s*(x{3,}|\*{3,}|your[-_]?|change[-_]?me|replace[-_]?me|example|sample|dummy|"
    r"placeholder|fake|test[-_]?(key|secret|token|pass)|<.*>|\$\{.*\}|%.*%|insert[-_]?)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str  # matches pentest-report-generator's SEVERITIES
    languages: tuple[str, ...]  # "python", "javascript", or "any"
    pattern: re.Pattern
    description: str
    remediation: str
    cwe: tuple[str, ...] = ()
    literal_group: int | None = None  # capture group holding a quoted literal, if any


def _literal_assignment(names: str) -> str:
    """`name = "literal"` / `name: "literal"`, where name is one of the names given."""
    return rf"""(?:{names})\s*[:=]\s*(['"])((?:(?!\1).)+)\1"""


RULES: list[Rule] = [
    Rule(
        "secret-aws-access-key", "Hardcoded AWS access key ID", "critical", ("any",),
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "An AWS access key ID is hardcoded in source.",
        "Remove the key from source and rotate it in IAM. Load credentials from the "
        "environment, a secrets manager, or an instance/task role instead.",
        cwe=("CWE-798",),
    ),
    Rule(
        "secret-private-key", "Hardcoded private key", "critical", ("any",),
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        "A private key is committed to source.",
        "Remove the key from source and the repository history, and treat it as "
        "compromised: generate and deploy a new keypair.",
        cwe=("CWE-798", "CWE-321"),
    ),
    Rule(
        "secret-github-token", "Hardcoded GitHub token", "critical", ("any",),
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
        "A GitHub personal access or app token is hardcoded in source.",
        "Remove it from source and revoke it at github.com/settings/tokens, then use "
        "an environment variable or a secrets manager.",
        cwe=("CWE-798",),
    ),
    Rule(
        "secret-slack-token", "Hardcoded Slack token", "high", ("any",),
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b"),
        "A Slack API token is hardcoded in source.",
        "Remove it from source and revoke/rotate it from the Slack app's settings.",
        cwe=("CWE-798",),
    ),
    Rule(
        "secret-generic-literal", "Hardcoded credential or API key", "high", ("any",),
        re.compile(_literal_assignment(
            r"api[-_]?key|apikey|secret[-_]?key|secret|access[-_]?token|auth[-_]?token|"
            r"password|passwd|pwd"
        ), re.IGNORECASE),
        "A variable named like a credential is assigned a quoted literal value, rather "
        "than read from the environment or a secrets store.",
        "Move the value out of source (environment variable, .env file kept out of git, "
        "or a secrets manager) and rotate it if it has ever been committed.",
        cwe=("CWE-798",),
        literal_group=2,
    ),
    Rule(
        "crypto-weak-hash-python", "Weak hash algorithm (MD5/SHA-1)", "medium", ("python",),
        re.compile(r"\bhashlib\.(md5|sha1)\s*\("),
        "MD5 and SHA-1 are broken for integrity/collision resistance and too fast for "
        "password hashing.",
        "Use SHA-256 or better for integrity checks, and a slow, salted algorithm "
        "(bcrypt, scrypt, Argon2, or PBKDF2) for passwords.",
        cwe=("CWE-327", "CWE-916"),
    ),
    Rule(
        "crypto-weak-hash-js", "Weak hash algorithm (MD5/SHA-1)", "medium", ("javascript",),
        re.compile(r"""createHash\(\s*['"](md5|sha1)['"]\s*\)"""),
        "MD5 and SHA-1 are broken for integrity/collision resistance and too fast for "
        "password hashing.",
        "Use SHA-256 or better for integrity checks, and a slow, salted algorithm "
        "(bcrypt, scrypt, Argon2, or PBKDF2) for passwords.",
        cwe=("CWE-327", "CWE-916"),
    ),
    Rule(
        "crypto-weak-cipher-python", "Weak symmetric cipher (DES/RC4)", "high", ("python",),
        re.compile(r"\b(DES|ARC4|RC4)\.new\s*\("),
        "DES and RC4 are considered broken and should not protect sensitive data.",
        "Use a modern authenticated cipher such as AES-GCM or ChaCha20-Poly1305.",
        cwe=("CWE-327",),
    ),
    Rule(
        "tls-verification-disabled-python", "TLS certificate verification disabled", "high",
        ("python",),
        re.compile(r"\bverify\s*=\s*False\b"),
        "A request is made with certificate verification turned off, which allows a "
        "machine-in-the-middle to intercept or tamper with it unnoticed.",
        "Remove verify=False. If an internal CA is involved, point verify at that CA's "
        "certificate bundle instead of disabling verification.",
        cwe=("CWE-295",),
    ),
    Rule(
        "tls-verification-disabled-js", "TLS certificate verification disabled", "high",
        ("javascript",),
        re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"),
        "TLS certificate verification is turned off, which allows a machine-in-the-middle "
        "to intercept or tamper with the connection unnoticed.",
        "Remove the override. If an internal CA is involved, supply its certificate via "
        "the `ca` option instead of disabling verification.",
        cwe=("CWE-295",),
    ),
    Rule(
        "injection-eval-python", "Use of eval()/exec() on dynamic input", "high", ("python",),
        re.compile(r"\b(eval|exec)\s*\("),
        "eval()/exec() run arbitrary code; if any part of the argument comes from a "
        "user, this is remote code execution.",
        "Avoid eval()/exec(). Use ast.literal_eval() for data, or a specific parser "
        "for the actual format involved.",
        cwe=("CWE-95",),
    ),
    Rule(
        "injection-eval-js", "Use of eval()/Function() on dynamic input", "high",
        ("javascript",),
        re.compile(r"\beval\s*\(|new\s+Function\s*\("),
        "eval() and the Function constructor run arbitrary code; if any part of the "
        "argument comes from a user, this is remote code execution.",
        "Avoid eval()/Function(). Parse data with JSON.parse() or a format-specific "
        "parser instead.",
        cwe=("CWE-95",),
    ),
    Rule(
        "injection-shell-python", "Shell command built from a variable", "high", ("python",),
        re.compile(r"\bos\.system\s*\(\s*(?:f['\"]|[a-zA-Z_][\w.]*\s*%|[a-zA-Z_][\w.]*\s*\+)|"
                    r"subprocess\.\w+\([^)]*shell\s*=\s*True"),
        "A shell command is built with string formatting/concatenation or run with "
        "shell=True; if any part comes from a user, this is command injection.",
        "Pass a list of arguments to subprocess with shell=False (the default), and "
        "never build a shell string from untrusted input.",
        cwe=("CWE-78",),
    ),
    Rule(
        "injection-shell-js", "Shell command built from a variable", "high", ("javascript",),
        re.compile(r"\b(exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[a-zA-Z_$][\w.]*\s*\+)"),
        "A shell command passed to child_process.exec is built by template-string "
        "interpolation or concatenation; if any part comes from a user, this is "
        "command injection.",
        "Use execFile/execFileSync (or spawn) with an argument array instead of a "
        "single shell string.",
        cwe=("CWE-78",),
    ),
    Rule(
        "injection-sql-python", "SQL query built from a variable", "high", ("python",),
        re.compile(r"\.execute\s*\(\s*(?:f['\"]|[a-zA-Z_][\w.]*\s*%|"
                    r"[a-zA-Z_][\w.]*\.format\(|[a-zA-Z_][\w.]*\s*\+)"),
        "A SQL query is built with an f-string, % formatting, .format(), or "
        "concatenation rather than passed as separate parameters; if any part comes "
        "from a user, this is SQL injection.",
        "Pass values as query parameters (the DB-API placeholder style, e.g. "
        "cursor.execute(sql, params)), never interpolated into the query text.",
        cwe=("CWE-89",),
    ),
    Rule(
        "injection-sql-js", "SQL query built from a variable", "high", ("javascript",),
        re.compile(r"\.query\s*\(\s*(?:`[^`]*\$\{|[a-zA-Z_$][\w.]*\s*\+)"),
        "A SQL query is built by template-string interpolation or concatenation "
        "rather than passed as separate parameters; if any part comes from a user, "
        "this is SQL injection.",
        "Use parameterized queries (e.g. `?` placeholders with a values array) "
        "instead of building the SQL string from variables.",
        cwe=("CWE-89",),
    ),
    Rule(
        "deserialization-pickle", "Untrusted data loaded with pickle", "high", ("python",),
        re.compile(r"\bpickle\.loads?\s*\("),
        "pickle.load()/loads() can execute arbitrary code while deserializing; if the "
        "data could come from a user, this is remote code execution.",
        "Use a data-only format (JSON, or a schema-checked format) for anything that "
        "crosses a trust boundary. Only unpickle data you created yourself.",
        cwe=("CWE-502",),
    ),
    Rule(
        "deserialization-yaml", "YAML loaded without a safe loader", "medium", ("python",),
        re.compile(r"\byaml\.load\s*\(\s*(?!.*Loader\s*=\s*yaml\.SafeLoader)[^)]*\)"),
        "yaml.load() without Loader=yaml.SafeLoader can construct arbitrary Python "
        "objects while parsing, which can lead to code execution.",
        "Use yaml.safe_load(), or yaml.load(data, Loader=yaml.SafeLoader).",
        cwe=("CWE-502",),
    ),
]


def matching_rules(language: str) -> list[Rule]:
    return [r for r in RULES if language in r.languages or "any" in r.languages]
