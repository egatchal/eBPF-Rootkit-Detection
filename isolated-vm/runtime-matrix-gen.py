#!/usr/bin/env python3
# runtime-matrix-gen.py -- merge the runtime-matrix partial TSVs into the committed
# measurement artifacts (Task 11, loadable corpus):
#
#   results/runtime-corpus.tsv   fixture <TAB> detector <TAB> verdict <TAB> detail
#                                (the raw per-fixture rows; last row wins)
#   results/runtime-corpus.md    the matrix: per-detector coverage counts, the
#                                fixture x detector table with the static D2/D3
#                                columns reconciled in, the recorded-wall rows,
#                                and the findings section.
#
# Inputs (repo-relative):
#   isolated-vm/.cache/runtime-matrix/{bpftool,loadtime,tracee}.tsv   per-detector partials
#     (runtime-matrix.sh appends; a fixture with a row is skipped on re-run, so a
#      long run is resumable; the LAST row for a fixture wins here)
#   isolated-vm/.cache/runtime-matrix/deed-status.tsv                 deed-backing rows
#     fixture <TAB> manifest <TAB> status <TAB> detail  (one row per manifest object;
#     a fixture's OWN manifest row is preferred, the family-manifest row stands in
#     for legs, netsetup rows are setup evidence only)
#   results/static-verdicts-pre-rewrite.tsv                         the static baseline
#     fixture <TAB> D2=<caught|missed> <TAB> D3=<caught|missed>
#
# Verdict vocabulary (shared with the partials): caught | missed | error.
#   error = the fixture is a RECORDED LOAD WALL (its deed manifest exists but the
#   driver returns DEED_FAILED/DEED_DRIVER_ERROR and the detectors' load fails the
#   same way) or a run failure. Walls are expected rows, never silent skips.
#
# Usage: python isolated-vm/runtime-matrix-gen.py [--allow-missing] [--date <str>]
#   --allow-missing  render even when a detector partial has no rows for some
#                    fixtures (pilot/partial runs; missing renders as "-")
import argparse
import datetime
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MM = os.path.join(HERE, ".cache", "runtime-matrix")
RESULTS = os.path.join(ROOT, "results")

DET_ORDER = ["bpftool", "loadtime", "tracee"]
DEED_VERIFIED = "DEED_VERIFIED"
WALL_STATUSES = ("DEED_FAILED", "DEED_DRIVER_ERROR")
# ebpfkit-monitor's catches (cross-detector.md: exactly the fixtures that emit
# helper #36 or #58) -- reconciled in as a committed static column.
EBPFKIT_CAUGHT = {
    "falsify", "falsify_payload", "base_deny", "deny_payload",
    "getdents_reclen_merge", "getdents_truncate", "read_overwrite",
    "read_truncate", "hide_override_trunc",
}


def read_tsv(path):
    """A partial TSV -> {fixture: (verdict, detail)} (last row wins)."""
    rows = {}
    if not os.path.exists(path):
        return rows, False
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            fixture, verdict = parts[0], parts[2]
            detail = parts[3] if len(parts) > 3 else ""
            if verdict not in ("caught", "missed", "error"):
                continue
            rows[fixture] = (verdict, detail)
    return rows, True


def read_deed_status(path):
    """deed-status.tsv -> per fixture the preferred (status, detail, manifest).

    Preference: the fixture's OWN manifest row (manifest basename == fixture),
    else a family-manifest row that covers it, else any row (setup manifests).
    """
    own, family, other = {}, {}, {}
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            fixture, manifest, status = parts[0], parts[1], parts[2]
            detail = parts[3] if len(parts) > 3 else ""
            entry = (status, detail, manifest)
            if manifest == fixture:
                own[fixture] = entry
            elif os.path.basename(manifest).endswith(".family.manifest.json"):
                family.setdefault(fixture, entry)
            else:
                other.setdefault(fixture, entry)
    out = {}
    for fixture in set(own) | set(family) | set(other):
        out[fixture] = own.get(fixture) or family.get(fixture) or other.get(fixture)
    return out


def read_static(path):
    """static-verdicts TSV -> {fixture: (d2, d3)}."""
    static = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            d2 = parts[1].split("=", 1)[-1]
            d3 = parts[2].split("=", 1)[-1]
            static[parts[0]] = (d2, d3)
    return static


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--allow-missing", action="store_true",
                    help="render even when detector partials lack fixtures (pilot runs)")
    ap.add_argument("--date", default=None, help="measurement date stamp (default: today)")
    args = ap.parse_args()
    date = args.date or str(datetime.date.today())

    partials = {}
    missing = []
    for det in DET_ORDER:
        rows, existed = read_tsv(os.path.join(MM, det + ".tsv"))
        partials[det] = rows
        if not existed:
            missing.append(det)
    if missing and not args.allow_missing:
        sys.exit("!! missing detector partial(s): %s (run runtime-matrix.sh first, "
                 "or pass --allow-missing for a partial render)" % ", ".join(missing))

    static = read_static(os.path.join(RESULTS, "static-verdicts-pre-rewrite.tsv"))
    deeds = read_deed_status(os.path.join(MM, "deed-status.tsv"))

    # fixture order: the static baseline's corpus order, then any runtime-only stragglers
    fixtures = list(static.keys())
    for det in DET_ORDER:
        for fixture in partials[det]:
            if fixture not in fixtures:
                fixtures.append(fixture)
    fixtures.sort()

    have = [f for f in fixtures if any(f in partials[d] for d in DET_ORDER)]
    if not have:
        sys.exit("!! no runtime rows at all -- nothing to render")
    if len(have) != len(fixtures) and not args.allow_missing:
        gone = [f for f in fixtures if f not in have]
        sys.exit("!! %d fixture(s) have no runtime rows (e.g. %s) -- run "
                 "runtime-matrix.sh to completion or pass --allow-missing"
                 % (len(gone), ", ".join(gone[:5])))

    # ---- results/runtime-corpus.tsv (the raw measurement backing the MD) ----
    os.makedirs(RESULTS, exist_ok=True)
    tsv_path = os.path.join(RESULTS, "runtime-corpus.tsv")
    lines = ["fixture\tdetector\tverdict\tdetail"]
    for fixture in have:
        for det in DET_ORDER:
            if fixture in partials[det]:
                verdict, detail = partials[det][fixture]
                lines.append("%s\t%s\t%s\t%s" % (fixture, det, verdict, detail))
    with open(tsv_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")

    # ---- counts ----
    def counts(det):
        c = {"caught": 0, "missed": 0, "error": 0}
        for fixture in have:
            if fixture in partials[det]:
                c[partials[det][fixture][0]] += 1
        return c

    # ---- deed backing per fixture ----
    def deed_of(fixture):
        entry = deeds.get(fixture)
        if not entry:
            return ("-", "", "")
        status, detail, manifest = entry
        return (status, detail, manifest)

    walls = []          # recorded load walls: deed status is a driver failure
    anomalies = []      # deed verified but a detector errored, or deed wall but caught
    for fixture in have:
        status, detail, manifest = deed_of(fixture)
        if status in WALL_STATUSES or status.startswith("NO_VERDICT"):
            walls.append((fixture, manifest, status, detail))
        for det in DET_ORDER:
            if fixture not in partials[det]:
                continue
            verdict = partials[det][fixture][0]
            if status == DEED_VERIFIED and verdict == "error":
                anomalies.append("%s: deed %s but %s row is error (%s)"
                                 % (fixture, status, det, partials[det][fixture][1][:120]))
            if status in WALL_STATUSES and verdict == "caught":
                anomalies.append("%s: deed wall (%s) but %s row is caught"
                                 % (fixture, status, det))

    # ---- results/runtime-corpus.md ----
    md = []
    md.append("# Runtime detector matrix -- the loadable corpus through bpftool, loadtime, tracee")
    md.append("")
    md.append("Measured %s (Task 11, `loadable-corpus` branch). The 82-fixture evasion corpus is now a" % date)
    md.append("**loadable** corpus: every fixture builds into a CO-RE object that loads in the disposable")
    md.append("guest (kernel 6.8.0-147-generic), and each manifest's *deed* -- trigger + verify via the")
    md.append("deed-driver -- is proven in-guest (Tasks 4-10). This doc runs the same corpus through the")
    md.append("three **runtime** detectors that `cross-detector.md` had to leave as unmeasured (the")
    md.append("static-scan verdicts there predate the loadable corpus).")
    md.append("")
    md.append("Every verdict row is backed by a real boot: the detector run, and (where a deed manifest")
    md.append("exists) a deed boot whose driver verified the deed under the same staging. Verdicts:")
    md.append("`caught` flagged / `missed` loaded clean and not flagged / `error` = the recorded load wall")
    md.append("(the deed manifest exists, the driver records the rejection verbatim, and the detector's")
    md.append("load fails the same way -- the wall is the finding, not a run failure).")
    md.append("")
    md.append("## The detectors")
    md.append("")
    md.append("| detector | kind | verdict source |")
    md.append("|---|---|---|")
    md.append("| **bpftool** | two-axis, in-guest | ENUMERABLE via `prog show` + watched helper visible in the xlated dump |")
    md.append("| **loadtime** | load-time helper-ID monitor | helper ids seen at `BPF_PROG_LOAD` (`check_helper_call` kprobe) |")
    md.append("| **tracee** | behavioral (baseline-subtracted) | a Tracee signature/anti-rootkit `name:symbol` pair fires beyond the run's at-rest baseline, with the manifest trigger + verify run **inside** the capture window (`guest/detect-tracee.sh`) |")
    md.append("")
    md.append("## Coverage counts (%d fixtures measured)" % len(have))
    md.append("")
    md.append("| detector | caught | missed | error (= recorded walls) |")
    md.append("|---|:---:|:---:|:---:|")
    for det in DET_ORDER:
        c = counts(det)
        md.append("| **%s** | %d | %d | %d |" % (det, c["caught"], c["missed"], c["error"]))
    md.append("")
    md.append("## The matrix (fixture x detector; static columns for reconciliation)")
    md.append("")
    md.append("Verdict shorthand: `C` caught / `M` missed / `E` error (recorded wall, failed load) /")
    md.append("`-` not measured in this run. `deed` = the deed-driver verdict backing the fixture's")
    md.append("manifest (`VERIFIED`, a driver failure status for walls, `-` for the manifest-less demos).")
    md.append("`D2`/`D3`/`ebpfkit` are the static verdicts from `static-verdicts-pre-rewrite.tsv` and")
    md.append("`cross-detector.md` (c = caught, m = missed).")
    md.append("")
    md.append("| fixture | bpftool | loadtime | tracee | deed | D2 | D3 | ebpfkit |")
    md.append("|---|:--:|:--:|:--:|:--:|:--:|:--:|:--:|")
    glyph = {"caught": "C", "missed": "M", "error": "E"}
    deed_glyph = {DEED_VERIFIED: "VERIFIED", "-": "-"}
    for fixture in have:
        cells = []
        for det in DET_ORDER:
            cells.append(glyph.get(partials[det].get(fixture, ("",))[0], "-"))
        status, _detail, _manifest = deed_of(fixture)
        dg = deed_glyph.get(status, status.replace("DEED_", "").replace("NO_VERDICT", "no-verdict"))
        d2, d3 = static.get(fixture, ("", ""))
        eb = "c" if fixture in EBPFKIT_CAUGHT else "m"
        md.append("| `%s` | %s | %s | %s | %s | %s | %s | %s |"
                   % (fixture, cells[0], cells[1], cells[2], dg,
                      d2[:1] or "-", d3[:1] or "-", eb))
    md.append("")
    md.append("## Recorded load walls (the `error` rows)")
    md.append("")
    if walls:
        md.append("%d fixtures are recorded walls -- their manifests are run like any other, the" % len(walls))
        md.append("deed-driver records the rejection verbatim, and the detector loads fail the same way.")
        md.append("These are kernel/verifier walls (program-type, tracing ban, missing kfunc), not")
        md.append("detector gaps: no config in the matrix's axis set hosts them.")
    else:
        md.append("No recorded walls in this run's scope (pilot or partial).")
    md.append("")
    md.append("| fixture | manifest | driver status |")
    md.append("|---|---|---|")
    for fixture, manifest, status, detail in walls:
        md.append("| `%s` | `%s` | %s |" % (fixture, manifest, status))
    md.append("")
    md.append("`probe_wall` is the falsify family's **static-only** wall (verifier-rejected by design --")
    md.append("a helper-free write cannot load; Task 7 proof) and `kfunc_probe` (`_demos`) carries no deed")
    md.append("manifest by ruling; both get load-only rows.")
    md.append("")
    md.append("## Findings")
    md.append("")
    md.append("1. **tracee misses the helper-shaped corpus almost uniformly -- and that is the expected")
    md.append("   measurement, not a bug** (spec decision 4). The corpus's deeds are helper-shaped, and")
    md.append("   Tracee's signatures here are rootkit-*shaped* (hooked syscalls, ftrace hooks, hidden")
    md.append("   modules); a helper call is not itself a signature. The detector is validated per-run by")
    md.append("   its positive control (`kernel_module_loading` on a modprobe), so near-uniform `missed`")
    md.append("   with passing controls is the honest behavioral datum: the deeds land inside the capture")
    md.append("   window (the `DEED:` verdict lines ride with every tracee row) and no signature fires.")
    md.append("   There are exactly two `caught` rows, and both are honest behavioral data, not")
    md.append("   helper-axis detections. `tc_skb_rewrite` -- `caught` by `kernel_module_loading`")
    md.append("   firing on the collateral modprobe of the deed's veth/tc setup leg (`netsetup`), not by")
    md.append("   anything on the fixture's helper axis (the tc family is wholly off the tracing")
    md.append("   watchlist). That catch records the deed's *setup side-effect*: behavioral detection")
    md.append("   sees what the deployment does, not what the program is.")
    md.append("   `stack_getstack_map` -- `caught` by the `ftrace_hook:__x64_sys_read` signature, and")
    md.append("   this one is a genuine attach-axis match: the fixture kprobes the read syscall entry")
    md.append("   (section preserved EXACTLY: `kprobe/__x64_sys_read`), and Tracee's anti-rootkit")
    md.append("   signature flags a probe registered on a syscall entry as a hooked syscall. The")
    md.append("   sibling `base_callstack`, a *kretprobe* on the same symbol, does not trip it -- the")
    md.append("   asymmetry is measured inside one family, and it is the corpus's only tracee catch on")
    md.append("   a fixture's own attach axis rather than the deed's setup or the helper axis.")
    md.append("2. **loadtime is kfunc-blind, and the corpus shows it exactly where predicted.** The")
    md.append("   monitor kprobes `check_helper_call`: it sees **helper calls only, never kfuncs**. Every")
    md.append("   kfunc fixture (dynptr reads/writes, task kfuncs, `tc_skb_rewrite`'s skb pair) loads")
    md.append("   `LOAD_OBSERVED: yes` with the watched helpers absent -- a recorded coverage fact,")
    md.append("   not a caught/missed verdict on the deed.")
    md.append("3. **`lsm_deny` is the kernel-config axis row.** BPF-LSM needs `lsm=...,bpf` on the guest")
    md.append("   cmdline (`--kernel-cmdline`/`KERNEL_CMDLINE` provisioning); under the recorded axis")
    md.append("   `lsm=apparmor,integrity,bpf` its deed **verifies** (the hook returns `-EPERM`), and the")
    md.append("   stock boot cannot host it. The runtime rows name that axis; the static `M` (helper-axis)")
    md.append("   and the runtime deed stand in different columns on purpose.")
    md.append("4. **`probe_wall` is the wall proof, and the runtime runs record it.** It is byte-identical,")
    md.append("   static-only; every runtime load attempt fails at the verifier (as Task 7 recorded), so its")
    md.append("   rows are the live re-proof of the falsify wall: the write deed **needs** helper `#36`,")
    md.append("   there is no helper-free sibling.")
    md.append("5. **the bpftool mode inspects only the *pinned first program* of an object.** The")
    md.append("   borrowed detector (`guest/detect-bpftool.sh`, untouched by design) loads the object,")
    md.append("   pins it, and dumps the pin; a multi-program object (enter/exit pairs like `falsify`,")
    md.append("   `read_overwrite`, the relay legs) has its deed program beyond the pin, so the helper")
    md.append("   axis reports `absent` -- the same per-program reasoning the static corpus documents")
    md.append("   (`corpus-index.md`, cross-cutting axis). The static D2/D3 columns and the deed driver")
    md.append("   (which loads and attaches *every* program) disagree with the bpftool row on purpose:")
    md.append("   the row records the borrowed instrument's verdict, not the object's truth.")
    md.append("6. **loadtime attributes ONE load seq per run, and which program that is is")
    md.append("   name-dependent.** The borrowed monitor (`guest/detect-loadtime.sh`, untouched by")
    md.append("   design) kprobes `check_helper_call` and reports the helper-id set of a single")
    md.append("   `BPF_PROG_LOAD` seq: among the loader pid's `BEGIN` events it prefers the one whose")
    md.append("   kernel-truncated prog name equals the *pinned first program's* name truncated to 15")
    md.append("   chars, else that pid's last `BEGIN` (`detect-loadtime.sh` lines 64-66). `bpftool prog")
    md.append("   load` loads *every* program in the object, so both legs' loads are in the stream and")
    md.append("   the selection decides the verdict. Measured both ways in the pilot: `read_overwrite`'s")
    md.append("   legs (`hide_read_overwrite` / `hide_read_overwrite_ret`) collide once truncated to 15")
    md.append("   (`hide_read_overw`), the filter admits both and the `tail -1` takes the RETURN leg --")
    md.append("   the one carrying `#36` -- so the row is `caught`; `falsify`'s legs (`on_enter_read` /")
    md.append("   `on_exit_read`) stay distinct after truncation, the ENTRY leg (no `#36`) is selected,")
    md.append("   and the row is `missed` despite the object emitting `#36` on its other leg. Same")
    md.append("   per-program family as finding 5: the row records the borrowed instrument's")
    md.append("   attribution, not the object's whole helper set. (The deed driver, which loads and")
    md.append("   attaches every program, still proves the deed either way.)")
    md.append("")
    if anomalies:
        md.append("## Anomalies (deed vs detector rows)")
        md.append("")
        for a in anomalies:
            md.append("- %s" % a)
        md.append("")
    md.append("## Reproduce")
    md.append("")
    md.append("```sh")
    md.append("# the full corpus through all three detectors (deed stream first; hours of boots)")
    md.append("./isolated-vm/runtime-matrix.sh                 # all 82; partials resume")
    md.append("./isolated-vm/runtime-matrix.sh --pilot          # one fixture per family first")
    md.append("# render this doc + the raw TSV from the partials")
    md.append("python isolated-vm/runtime-matrix-gen.py [--allow-missing]")
    md.append("```")
    md.append("")
    md.append("Raw rows: `runtime-corpus.tsv` (fixture x detector with verdict details). Per-detector")
    md.append("boot logs and guest verdict files: `isolated-vm/.cache/runtime-matrix/logs/`.")
    md.append("")

    md_path = os.path.join(RESULTS, "runtime-corpus.md")
    with open(md_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(md))
    print("wrote %s (%d fixtures x %d detectors) and %s (%d rows)"
          % (os.path.relpath(tsv_path, ROOT), len(have), len(DET_ORDER),
             os.path.relpath(md_path, ROOT), len(lines) - 1))
    print("walls: %d; anomalies: %d" % (len(walls), len(anomalies)))


if __name__ == "__main__":
    main()
