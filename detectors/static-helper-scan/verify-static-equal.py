#!/usr/bin/env python
"""verify-static-equal.py — static-verdict regression gate (loadable-corpus prep).

Compares two per-sample static-scan verdict tables, the pre-rewrite one (old `.bpf.o`
corpus, results/static-verdicts-pre-rewrite.tsv) and the post-rewrite one, and asserts
every sample's D2 and D3 verdict is unchanged. The corpus counts (22 caught @ D2 /
50 caught @ D3 of 82) are committed results; this gate is what catches a CO-RE rewrite
that silently drifts a helper id, section name, or kfunc name.

TSV schema (one line per sample, both sides identical):
    <sample>\tD2=<caught|missed>\tD3=<caught|missed>
Empty lines and `#`-comment lines are ignored. Sample names are unique per table.

Verdicts are produced by scan.sh exit codes: 0 = missed, 1 = caught (2+ = tool failure,
which never reaches this file).

Usage:
    python verify-static-equal.py <old.tsv> <new.tsv>

Exit codes:
    0  tables identical (every sample, D2 and D3 both match)
    1  drift: one or more samples differ, missing, or extra (each printed, with rule)
    2  usage / parse error (bad args, unreadable file, malformed line)
"""
import argparse
import sys

RULES = ("D2", "D3")
VERDICTS = ("caught", "missed")


def fail_usage(msg):
    print(f"!! verify-static-equal: {msg}", file=sys.stderr)
    sys.exit(2)


def load_table(path):
    """Parse one TSV into {sample: {rule: verdict}}; exit 2 on any malformed line."""
    table = {}
    try:
        with open(path, encoding="utf-8") as f:
            for lineno, line in enumerate(f, 1):
                line = line.rstrip("\n")
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                fields = line.split("\t")
                if len(fields) != 3:
                    fail_usage(f"{path}:{lineno}: expected 3 tab-separated fields, "
                               f"got {len(fields)}: {line!r}")
                sample, d2, d3 = fields
                if not sample:
                    fail_usage(f"{path}:{lineno}: empty sample name: {line!r}")
                if not (d2.startswith("D2=") and d3.startswith("D3=")):
                    fail_usage(f"{path}:{lineno}: fields must be D2=<v> and D3=<v>: {line!r}")
                verdicts = {"D2": d2[len("D2="):], "D3": d3[len("D3="):]}
                for rule, verdict in verdicts.items():
                    if verdict not in VERDICTS:
                        fail_usage(f"{path}:{lineno}: {rule} verdict must be one of "
                                   f"{VERDICTS}, got {verdict!r}")
                if sample in table:
                    fail_usage(f"{path}:{lineno}: duplicate sample {sample!r}")
                table[sample] = verdicts
    except OSError as e:
        fail_usage(f"cannot read {path}: {e}")
    return table


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="verify-static-equal.py",
        description="Compare two static-verdict TSVs (<sample>\\tD2=<caught|missed>\\tD3=<caught|missed>).",
    )
    ap.add_argument("old_tsv", help="pre-rewrite verdict table")
    ap.add_argument("new_tsv", help="post-rewrite verdict table")
    args = ap.parse_args(argv)

    old = load_table(args.old_tsv)
    new = load_table(args.new_tsv)

    if not old and not new:
        fail_usage("both tables are empty")

    drifts = []
    for sample in sorted(set(old) | set(new)):
        if sample not in old:
            drifts.append(f"{sample}: extra in {args.new_tsv} "
                          f"(absent from {args.old_tsv})")
        elif sample not in new:
            drifts.append(f"{sample}: missing from {args.new_tsv} "
                           f"(present in {args.old_tsv})")
        else:
            for rule in RULES:
                if old[sample][rule] != new[sample][rule]:
                    drifts.append(
                        f"{sample}: {rule} drifted "
                        f"{old[sample][rule]} -> {new[sample][rule]}")

    if drifts:
        print(f"!! static-verdict drift: {len(drifts)} difference(s) "
              f"between {args.old_tsv} and {args.new_tsv}")
        for d in drifts:
            print(f"  DRIFT {d}")
        print(f"old: {len(old)} samples, new: {len(new)} samples")
        return 1

    print(f"OK: {len(old)} sample verdict(s) identical across both tables")
    return 0


if __name__ == "__main__":
    sys.exit(main())