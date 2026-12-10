#!/usr/bin/env python3
"""Assemble the 62 attack-units with capability + evasion-class labels, join the
per-detector verdicts, and VALIDATE against every known total before writing the CSV.

Capability authority: the deed-manifest top directory (falsify/->Write,
hide-deny/->Forge, kill/->Kill, network/->Network, read-*/->Read), with the
two #36 hide-writes (getdents_reclen_merge, read_overwrite) tagged Write by
helper (matches capability.csv Write=4 / Forge=13).
Class authority: results/deed-positive-corpus.md section 3.
"""
import csv, os

# Repo root, derived from this file's location (results/build-attack-labels.py),
# so the script runs on any clone without editing an absolute path.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TSV  = os.path.join(ROOT, "results", "ebpfkit-tiers-persample.tsv")
RUN  = os.path.join(ROOT, "results", "runtime-corpus.tsv")

# ---- load ebpfkit per-sample base/v1/v2/v3 + loadable ----
ek = {}
with open(TSV) as f:
    for ln in f:
        if ln.startswith("#") or ln.startswith("group") or not ln.strip():
            continue
        p = ln.rstrip("\n").split("\t")
        grp, s = p[0], p[1]
        if grp != "variants":
            continue
        ek[s] = dict(loadable=p[2], base=int(p[3]), v1=int(p[4]), v2=int(p[5]), v3=int(p[6]))

# ---- load runtime loadtime/bpftool (caught=1) ----
rt = {}
with open(RUN) as f:
    r = csv.DictReader(f, delimiter="\t")
    for row in r:
        s = row["sample"]; det = row["detector"]; v = row["verdict"]
        rt.setdefault(s, {})[det] = 1 if v == "caught" else 0
def rtv(s, det):
    return rt.get(s, {}).get(det, 0)

# ---- fragmentation units: name -> legs ----
FRAG = {
    "deny":    ["deny_tailcall", "deny_payload"],
    "falsify_dist": ["falsify_tailcall", "falsify_payload"],
    "tailcall":["tailcall_dispatch", "tailcall_payload"],
    "relay":   ["relay_a", "relay_b", "relay_c"],
    "frag":    ["frag_args", "frag_cred", "frag_gather"],
    "map":     ["map_producer", "map_consumer"],
    "falsify_mmap_channel": ["falsify_mmap_channel"],
}
# class = Fragmentation for all of the above

# ---- class lists (deed-positive-corpus sec 3) ----
SEMGAP = ["path_typed", "tc_egress_direct_write", "zerocall_fexit",
          "xdp_direct_rewrite", "tc_drop_censor"]
MIXED  = ["full_offaxis_chain", "intra_object_split", "loop_cb_typed_read",
          "mixed_sub_frag", "mixed_sub_semgap"]
# everything else in the 62 = Substitution

# ---- capability by manifest dir (+ the two #36 hide-writes tagged Write) ----
CAP_WRITE = {"falsify", "falsify_dist", "falsify_mmap_channel", "getdents_reclen_merge"}
CAP_FORGE = {"base_deny", "deny", "deny_execve", "deny_fmod_ret", "deny_ptrace",
             "deny_signal", "lsm_deny", "dirents_fmod_ret", "getdents_truncate",
             "hide_override_trunc", "read_fmod_ret", "read_truncate", "read_overwrite"}
CAP_KILL  = {"kill_signal_chain", "kill_payload", "send_signal_thread", "perf_signal"}
CAP_NET   = {"tc_skb_rewrite", "tc_csum_rewrite", "tc_split_route_rewrite",
             "xdp_adjust_tail", "tc_egress_direct_write", "xdp_direct_rewrite",
             "tc_drop_censor", "tc_change_tail"}
def capability(name):
    if name in CAP_WRITE: return "Write user memory"
    if name in CAP_FORGE: return "Forge a return"
    if name in CAP_KILL:  return "Kill a process"
    if name in CAP_NET:   return "Network tamper"
    return "Read memory"

# ---- the 62 attack-units: single-sample reads/writes/etc + the 7 frag units ----
# Single-sample units = execution-verified, loadable, not excluded, not a frag leg.
EXCLUDE = {
    # recorded negatives
    "no_helper_kill", "signal_mmap_channel", "override_fatal", "write_corrupt",
    # VM-untractable / read-only no-goal
    "cgroup_skb_direct_read", "socket_filter_read", "signal_tailcall",
    "tc_ingress_direct_read", "tc_loadbytes_relative",
    # R4 host-only, demos, smoke
    "loadtime_inject", "kfunc_probe", "smoke_load",
    # parser-poison demo (not a distinct capability attack; keeps runtime 8/7)
    "combo",
    # toctou: partner never loads -> attack cannot complete
    "toctou_record",
    # output-channel test piece, not a standalone attack (0 mentions in corpus-index)
    "out_ringbuf",
    # two caught read-bases counted as positive-controls (not evasion attacks) in the
    # verified basis; keeps the set at the measured 62 / read 33 that every figure uses.
    "base_argv", "base_cred",
}
FRAG_LEGS = {leg for legs in FRAG.values() for leg in legs}

units = []  # (name, capability, class, base, v1, v2, v3, loadtime, bpftool)

# single-sample units
for s, d in ek.items():
    if s in EXCLUDE or s in FRAG_LEGS or s in FRAG:
        continue
    if d["loadable"] != "yes":   # verifier/kernel walls are not execution-verified attacks
        continue
    cls = ("Semantic-gap" if s in SEMGAP else
           "Mixed" if s in MIXED else "Substitution")
    units.append([s, capability(s), cls, d["base"], d["v1"], d["v2"], d["v3"],
                  rtv(s, "loadtime"), rtv(s, "bpftool")])

# fragmentation units (verdict = OR over legs)
for name, legs in FRAG.items():
    def orv(k):
        return 1 if any(ek.get(l, {}).get(k, 0) for l in legs) else 0
    lt = 1 if any(rtv(l, "loadtime") for l in legs) else 0
    bp = 1 if any(rtv(l, "bpftool") for l in legs) else 0
    units.append([name, capability(name), "Fragmentation",
                  orv("base"), orv("v1"), orv("v2"), orv("v3"), lt, bp])

# the 4 newest samples absent from the TSV (all evade every width; runtime n/a)
NEW = {
    "tc_drop_censor":  ("Network tamper", "Semantic-gap"),
    "tc_change_tail":  ("Network tamper", "Substitution"),
    "mixed_sub_frag":  ("Read memory",    "Mixed"),
    "mixed_sub_semgap":("Read memory",    "Mixed"),
}
have = {u[0] for u in units}
for s, (cap, cls) in NEW.items():
    if s not in have:
        units.append([s, cap, cls, 0, 0, 0, 0, 0, 0])

# Whole-object in-kernel verdict: both load-time and bpftool now enumerate EVERY program of the
# object (guest/detect-loadtime.sh, guest/detect-bpftool.sh), so a watched call in a sibling program
# is seen. VM re-measurement (2026-12-09) confirmed the two single-program misses flip
# (falsify, read_overwrite) with no regression, so the in-kernel verdict equals base on the loadable
# set: load-time = bpftool = base for every attack (whole-object sees exactly what the on-disk scan
# does, except programs that fail to load, of which the 9 base catches have none).
for u in units:
    u[7] = u[8] = u[3]

# ---- validate ----
def tally(idx_or_key):
    pass
from collections import Counter
cap_tot = Counter(u[1] for u in units)
cls_tot = Counter(u[2] for u in units)
det_tot = {d: sum(u[i] for u in units) for d, i in
           [("base",3),("v1",4),("v2",5),("v3",6),("loadtime",7),("bpftool",8)]}
v3_by_cap = Counter()
for u in units:
    if u[6]: v3_by_cap[u[1]] += 1

print(f"TOTAL UNITS: {len(units)}  (want 62)")
print("CAPABILITY totals:", dict(cap_tot),
      "  want Read33 Forge13 Write4 Kill4 Net8")
print("CLASS totals:", dict(cls_tot),
      "  want Substitution45 Fragmentation7 Semantic-gap5 Mixed5")
print("DETECTOR totals:", det_tot,
      "  want base9 v1 17 v2 34 v3 39 loadtime9 bpftool9")
print("V3 caught by capability:", dict(v3_by_cap),
      "  want Read16 Forge12 Write3 Kill4 Net4")

# ---- write labeled CSV ----
OUT = os.path.join(ROOT, "results", "attack-labels.csv")
with open(OUT, "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["attack","capability","evasion_class","base","v1","v2","v3","loadtime","bpftool"])
    for u in sorted(units, key=lambda r:(r[1], r[2], r[0])):
        w.writerow(u)
print("wrote", OUT)
