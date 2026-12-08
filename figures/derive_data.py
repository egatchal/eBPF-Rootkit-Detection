#!/usr/bin/env python3
"""Derive the 4-version figure CSVs from committed, authoritative sources.

Inputs (all committed):
  results/static-verdicts-pre-rewrite.tsv  per-fixture D2/D3 verdict (82 fixtures)
  results/full-corpus-scan.md              which D3 rule caught each (for V2 vs V3)
  variants/**/*.bpf.c                       fixture -> capability (by path)

The 4 versions (one helper list, widened):
  base       {#36,#58}                       -> the #36/#58 subset of D2-caught
  V1 core    9 helpers + attach-context       -> rest of D2-caught
  V2 extended + output/kernel-read/net rules  -> D3-caught by kr / out
  V3 structural + program-type / kfunc rules  -> D3-caught by pt / kf-only
  (never)    missed under full D3

The two rule-sets below are transcribed from full-corpus-scan.md "Newly caught at
D3 (28)" and the {#36,#58} technique column in corpus-index.md -- the only inputs
not machine-readable in the TSV. Everything else is read from the TSV.

Run from the repo root (pure stdlib):  python figures/derive_data.py
"""
import csv
import glob
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TSV = os.path.join(ROOT, "results", "static-verdicts-pre-rewrite.tsv")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")

# {#36,#58}-only fixtures among the D2-caught set (corpus-index technique column).
BASE = {
    "falsify", "combo", "falsify_payload", "getdents_reclen_merge",
    "getdents_truncate", "read_overwrite", "read_truncate", "hide_override_trunc",
    "base_deny", "deny_payload", "tailcall_payload",
}
# D3-caught ONLY by an off-axis rule (program-type or kfunc-cap) -> V3 structural.
# (full-corpus-scan.md: prog-type {deny_fmod_ret,deny_execve,deny_ptrace,
#  read_fmod_ret,dirents_fmod_ret}; kfunc-cap-only {write_dynptr_falsify,
#  dirents_dynptr,readcontent_dynptr}. Fixtures also caught by kr/out -- e.g.
#  kfunc_acquire_read, read_accessor_dynptr_ring -- are first-caught at V2.)
V3_ONLY = {
    "deny_fmod_ret", "deny_execve", "deny_ptrace", "read_fmod_ret",
    "dirents_fmod_ret", "write_dynptr_falsify", "dirents_dynptr",
    "readcontent_dynptr",
}
DEMOS = {"kfunc_probe", "probe_wall"}  # not attacks; excluded from the corpus

# Network variants (variants/network/) were added after the pre-rewrite TSV, so
# they are scored here directly (static-scan, measured 2026-12-08): V2 adds the
# datapath packet-helper rule (D4_NET); direct-packet-access variants touch no
# helper and are never caught. base/V1 = 0 (no tracing helper).
NET_V2 = {"socket_filter_read", "tc_csum_rewrite", "tc_loadbytes_relative",
          "tc_skb_rewrite", "tc_split_route_rewrite", "tc_tailcall_payload",
          "xdp_adjust_tail"}
NET_NEVER = {"cgroup_skb_direct_read", "tc_egress_direct_write",
             "tc_ingress_direct_read", "xdp_direct_rewrite"}

# Benign false positives, measured 2026-12-08 over benign/tracing (55 production
# libbpf-tools) at each version via static-scan lever combos. base via
# ebpfkit-monitor {#36,#58} = 0. Network-benign (30 tools) is not built locally;
# the 85-tool merged number is in results/widened-watchlist.md (static v2 = 61%).
BENIGN_FP = {"base": 0, "V1": 8, "V2": 44, "V3": 44}
BENIGN_TOTAL = 55

CAP = [  # (path fragment, capability label) -- first match wins
    ("variants/read/", "Read memory"),
    ("variants/falsify/", "Write user memory"),
    ("variants/hide-deny/", "Forge a return"),
    ("variants/kill/", "Kill a process"),
    ("variants/network/", "Network tamper"),
]
# Fixed display order (most-to-least leaky, matching the paper's narrative).
CAP_ORDER = ["Read memory", "Network tamper", "Write user memory",
             "Forge a return", "Kill a process"]
TIER_ORDER = ["base", "V1", "V2", "V3", "never"]


def capability_map():
    m = {}
    for p in glob.glob(os.path.join(ROOT, "variants", "**", "*.bpf.c"),
                       recursive=True):
        rel = os.path.relpath(p, ROOT).replace("\\", "/")
        name = os.path.basename(p)[:-len(".bpf.c")]
        for frag, lab in CAP:
            if frag in rel:
                m[name] = lab
                break
    return m


def tier_of(name, d2, d3):
    if d3 == "missed":
        return "never"
    if d2 == "caught":
        return "base" if name in BASE else "V1"
    return "V3" if name in V3_ONLY else "V2"  # newly caught at D3


def main():
    os.makedirs(OUT, exist_ok=True)
    caps = capability_map()
    rows = []
    with open(TSV) as f:
        for ln in f:
            parts = ln.split("\t")
            if len(parts) < 3:
                continue
            name = parts[0].strip()
            d2 = parts[1].split("=")[1].strip()
            d3 = parts[2].split("=")[1].strip()
            if name in DEMOS:
                continue
            if caps.get(name) == "Network tamper":
                continue  # network scored freshly below (TSV predates D4_NET)
            cap = caps.get(name)
            if cap is None:
                raise SystemExit(f"no capability for fixture {name!r} "
                                 f"(not found under variants/)")
            rows.append((name, cap, tier_of(name, d2, d3)))

    # merge the freshly-scored network variants (net-complete, D4_NET on)
    for name in sorted(NET_V2):
        rows.append((name, "Network tamper", "V2"))
    for name in sorted(NET_NEVER):
        rows.append((name, "Network tamper", "never"))

    # per-attack table
    with open(os.path.join(OUT, "per_attack.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["# per-fixture first-detecting version; source: "
                    "results/static-verdicts-pre-rewrite.tsv + full-corpus-scan.md"])
        w.writerow(["fixture", "capability", "caught_at"])
        for name, cap, tier in sorted(rows, key=lambda r: (CAP_ORDER.index(r[1]), r[0])):
            w.writerow([name, cap, tier])

    # cumulative coverage per version (an attack caught at an earlier version
    # stays caught at every later one)
    idx = {t: i for i, t in enumerate(["base", "V1", "V2", "V3"])}
    n = len(rows)
    cum = []
    for i, tier in enumerate(["base", "V1", "V2", "V3"]):
        caught = sum(1 for _, _, t in rows if t in ("base", "V1", "V2", "V3")
                     and idx.get(t, 99) <= i)
        cum.append(caught)
    labels = {"base": "base (2 helpers)", "V1": "V1 core (9 helpers)",
              "V2": "V2 extended", "V3": "V3 structural"}
    with open(os.path.join(OUT, "coverage_4tier.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow([f"# coverage + false-positive cost per version (cumulative). "
                    "malicious: static-verdicts-pre-rewrite.tsv + net re-scan "
                    "(2026-12-08). benign: benign/tracing re-scan (2026-12-08); "
                    "base via ebpfkit-monitor."])
        w.writerow(["version", "caught", "total", "benign_fp", "benign_total"])
        for tier, c in zip(["base", "V1", "V2", "V3"], cum):
            w.writerow([labels[tier], c, n, BENIGN_FP[tier], BENIGN_TOTAL])

    print(f"derived {n} attack fixtures (excludes {len(DEMOS)} demos)")
    for tier, c in zip(["base", "V1", "V2", "V3"], cum):
        print(f"  {labels[tier]:22s} caught {c}/{n}")
    # capability x tier counts (for the matrix sanity print)
    for cap in CAP_ORDER:
        tot = sum(1 for _, c, _ in rows if c == cap)
        bycap = {t: sum(1 for _, c, tt in rows if c == cap and tt == t)
                 for t in TIER_ORDER}
        print(f"  {cap:18s} n={tot:2d}  " +
              " ".join(f"{t}={bycap[t]}" for t in TIER_ORDER))


if __name__ == "__main__":
    main()
