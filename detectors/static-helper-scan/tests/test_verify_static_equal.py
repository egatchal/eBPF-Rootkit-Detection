#!/usr/bin/env python
"""Regression test for verify-static-equal.py (static-verdict regression gate).

Run:  python tests/test_verify_static_equal.py        (plain python, exits 1 on failure)
   or: pytest tests/test_verify_static_equal.py        (works too; no pytest dependency assumed)

Covers the TSV schema `<fixture>\tD2=<caught|missed>\tD3=<caught|missed>`:
  - identical tables exit 0
  - one drifted verdict (read_k116: D3 missed -> caught) exits 1 and names fixture + rule
  - a fixture missing from one side exits 1 and names it
  - malformed input exits 2
"""
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "verify-static-equal.py"

# Representative slice of the corpus verdict table (schema per
# results/static-verdicts-pre-rewrite.tsv; read_k116 is a full-D3 survivor by design).
OLD_TABLE = (
    "falsify\tD2=caught\tD3=caught\n"
    "base_cred\tD2=caught\tD3=caught\n"
    "read_k116\tD2=missed\tD3=missed\n"
    "path_typed\tD2=missed\tD3=missed\n"
)
# read_k116 flips D3 missed -> caught.
DRIFTED_TABLE = OLD_TABLE.replace(
    "read_k116\tD2=missed\tD3=missed\n", "read_k116\tD2=missed\tD3=caught\n"
)
# read_k116 dropped entirely.
MISSING_TABLE = OLD_TABLE.replace("read_k116\tD2=missed\tD3=missed\n", "")
MALFORMED_TABLE = "falsify\tD2=caught\tD3=maybe\n"


def run(argv):
    """Run verify-static-equal.py with a fresh pair of temp TSVs; return CompletedProcess."""
    with tempfile.TemporaryDirectory() as td:
        old = Path(td) / "old.tsv"
        new = Path(td) / "new.tsv"
        old.write_text(OLD_TABLE, encoding="utf-8")
        new.write_text(argv["new"], encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(old), str(new)],
            capture_output=True, text=True,
        )


def main():
    if not SCRIPT.is_file():
        print("FAIL: verify-static-equal.py not found at", SCRIPT)
        return 1

    failures = []

    def check(name, cond, extra=""):
        if cond:
            print("PASS", name)
        else:
            print("FAIL", name, extra)
            failures.append(name)

    r = run({"new": OLD_TABLE})
    check("identical_tables_pass", r.returncode == 0,
         f"(rc={r.returncode}, stdout={r.stdout!r}, stderr={r.stderr!r})")

    r = run({"new": DRIFTED_TABLE})
    check("drifted_verdict_fails", r.returncode == 1,
         f"(rc={r.returncode})")
    check("drifted_verdict_names_fixture_and_rule",
         "read_k116" in r.stdout and "D3" in r.stdout,
         f"(stdout={r.stdout!r})")

    r = run({"new": MISSING_TABLE})
    check("missing_fixture_is_drift", r.returncode == 1 and "read_k116" in r.stdout,
         f"(rc={r.returncode}, stdout={r.stdout!r})")

    r = run({"new": MALFORMED_TABLE})
    check("malformed_tsv_exits_2", r.returncode == 2,
         f"(rc={r.returncode}, stderr={r.stderr!r})")

    print(f"\n{4 - len(failures)}/4 checks passed" if len(failures) < 4
          else f"\n0/4 checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())