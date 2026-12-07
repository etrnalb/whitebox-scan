# White-Box Source Code Scanner

A white-box pentest means the tester has the source, not just the running app. This
tool scans that source three ways and writes the result straight into a findings file
that [pentest-report-generator](https://github.com/etrnalb/pentest-report-generator)
can turn into a client report:

1. **Code patterns** - hardcoded secrets, SQL/command injection shapes, weak crypto,
   disabled TLS verification, and unsafe deserialization, in Python and JavaScript/TypeScript.
2. **Vulnerable dependencies** - pinned versions in `requirements.txt` or `package.json`,
   checked against [OSV.dev](https://osv.dev)'s free, keyless vulnerability database.
3. **Secrets in git history** - the same secret patterns, run over every commit, so a
   credential that was added and later "removed" is still caught.

## What this is not

It's pattern-matching, not real static analysis: no parsing, no data-flow or taint
tracking. It will miss real bugs that don't match a pattern, and can flag safe code
that merely looks risky (e.g. a parameterized-looking call it doesn't recognize).
Treat every result as something to check by eye, not a confirmed finding - which is
also why the generated TOML leaves the executive summary for a human to write.

## Try it

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

# Scan the included, deliberately vulnerable sample app:
python3 scan.py sample/vulnerable_app -o findings.toml

# See a secret get caught even after a later commit "removes" it:
sh sample/history_demo.sh
```

`sample/findings.toml` and `sample/sample-report.pdf` are real output from scanning
`sample/vulnerable_app`, including a live OSV.dev dependency check, run while building
this - not hand-written. Feed a findings file into
[pentest-report-generator](https://github.com/etrnalb/pentest-report-generator) to get
the same kind of PDF:

```bash
python3 /path/to/pentest-report-generator/report.py findings.toml --initial --pdf -o report.html
```

## Usage

```bash
python3 scan.py /path/to/codebase -o findings.toml \
  --client "Acme Corp" --title "White-Box Source Code Review" --tester "Your Name"
```

`--no-dependencies` skips the OSV.dev check (e.g. if you're offline); `--no-history`
skips the git-log scan (e.g. on a huge, long-lived repository, where reading the
whole history can be slow).

## Design

* `rules.py` - the regex rules for code patterns, each with a severity, a CWE, and a
  fixed description/remediation.
* `scanner.py` - walks the tree, applies the rules, groups hits into one Finding per
  rule (not one per line, so ten hits of the same issue don't read as ten findings).
* `dependencies.py` - parses pinned versions out of `requirements.txt`/`package.json`
  and batches them to OSV.dev. An unpinned version (`>=1.0`, `^1.2.3`) can't be checked
  and is silently skipped - documented here, not hidden.
* `git_history.py` - runs `git log --all -p` once and scans every added line for the
  same secret patterns `scanner.py` uses.
* `findings.py` - the shared `Finding` type and the TOML writer that matches
  pentest-report-generator's schema.

```bash
python3 -m unittest discover tests
```

30 tests, all against mocked HTTP/a throwaway git repo except one, which checks the
TOML this tool writes against pentest-report-generator's own loader directly (skipped
if that repo isn't checked out alongside this one).
