# One widened watchlist: coverage vs false positives, unified basis

**What this is.** The single authoritative measurement behind the deck's RQ2/RQ3 figures. One
helper watchlist, widened in stages, scored against the same evasion benchmark and the same benign
benchmark at every stage. Supersedes the split measurements in `false-positives-realworld.md` (benign
tracing only) and `false-positives-network.md` (benign datapath only) by scoring **all 85 benign
tools under the one list**.

Date: 2026-12-02. Scanner: `detectors/static-helper-scan` (own `llvm-objdump` + awk
re-implementation of the helper-scan method). The network packet helpers are the `D4_NET` lever,
folded into the fully widened "static v2" stage.

> **Why 79 here but 63 in `cross-detector.md`.** This measures the benchmark **after** the 2026-12-04
> expansion (commit `6a3daa1`: network packet-tamper family + more kill/channel variants, ~16 new
> loadable programs); `cross-detector.md` / `full-corpus-scan.md` / `runtime-corpus.md` measured the
> earlier **82-fixture / 63-loadable** benchmark. Same growing benchmark, two snapshots,
> `63 + added fixtures ≈ 79`, with every detector count rising accordingly. **79 is the current,
> authoritative basis** (used by the `../figures/`). Full reconciliation:
> [`README.md`](README.md#benchmark-count-reconciliation--63-vs-79-read-before-citing-either).

## The stages (one list, widened)

| Stage | Watched set |
|---|---|
| **ebpfkit-monitor** | `#36`, `#58` (the shipped tool's 2 helpers) |
| **static v1** (D2) | `#36 #58 #109 #112 #114 #117 #147 #148 #191` + attach-context rules (9 helpers) |
| **static v2** (D3 + network) | v1 + hardening rules (program type, output channels, kernel-read at any attach, kfuncs) + datapath packet helpers (`#9 #10 #11 #26 #65 #68`) |

## Malicious coverage (79 loadable evasion programs)

| Detector | Caught | of 79 |
|---|:--:|:--:|
| ebpfkit-monitor | 12 | 15% |
| static v1 | 24 | 30% |
| **static v2 (fully widened)** | **49** | 62% |
| loadtime (runtime) | 11 | 14% |
| bpftool (runtime) | 10 | 13% |

**30 survive the fully widened static v2**, by taxonomy root:

| Root | Count | What it is |
|---|:--:|---|
| R1 substitution | 12 | an unwatched sibling the list could still chase |
| R2 semantic-gap | 6 | direct or typed access with no helper call (incl. 4 network direct-packet-access) |
| R3 fragmentation | 9 | the effect split across programs |
| Mixed | 3 | spans two roots |

The structural floor (R2 + R3 + mixed = 18) is flat across every stage and every detector: no
watchlist width reaches it. Only substitution shrinks as the list widens (missed 49 → 37 → 12).
Substitution pool = 61 (79 − 18); substitution caught = 12 / 24 / 49 = **20% / 39% / 80%**.

Runtime detectors are narrow: loadtime (11) and bpftool (10) flag only `write_user` (#36) and
`override_return` (#58); they miss `send_signal` and every packet helper.

### By capability (loadable, fully widened)

| Capability | Watched helper | Programs | Caught | Evades |
|---|---|:--:|:--:|:--:|
| Read memory | `#112` + siblings | 40 | 21 | 19 |
| Network tamper | `#9 #26` | 10 | 6 | 4 |
| Write user memory | `#36` | 5 | 3 | 2 |
| Forge a return | `#58` | 15 | 13 | 2 |
| Kill a process | `#109` | 9 | 6 | 3 |

Evade totals (19 + 4 + 2 + 2 + 3 = 30) reconcile with the detector survivor count. Read and network
keep a genuine escape (direct/typed access, 19 and 4); the write/forge/kill evaders are tail-call
relocations (the payload is caught alone) or map channels that need a cooperating reader, not a true
off-axis effect. The no-helper write and kill attempts are verifier-refused and excluded from the
loadable counts above.

## Benign false positives (85 production tools, same widened list)

Benchmark = 55 tracing tools (`libbpf-tools`, `benign/tracing/`) + 30 datapath tools (xdp-tutorial and
kernel selftests, `benign/network/`).

| Stage | Flagged | of 85 | rate |
|---|:--:|:--:|:--:|
| ebpfkit-monitor | 0 | 85 | 0% |
| static v1 | 8 | 85 | 9% |
| **static v2 (fully widened)** | 52 | 85 | **61%** |

## Finding

Widening the one watchlist raises substitution coverage from 20% to 80%, but drives the benign
false-positive rate from 0% to **61% of 85 real production tools**, and never reaches the structural
floor (30 survivors). The gain is bought entirely in the substitution bucket and paid for in false
positives; fragmentation, semantic-gap and direct-access techniques are untouched at any width.

## Reproduce

```sh
# malicious, per stage, over the loadable evasion benchmark
#   ebpfkit-monitor: detectors/analyze.sh <obj>
#   static v1:  docker run --rm -v <dir>:/samples:ro static-helper-scan /samples/<obj>
#   static v2:  add -e D3 -e D4_NET
# benign, all 85, static v2 (fully widened):
for o in $(find benign/tracing benign/network -name '*.o'); do
  D3=1 D4_NET=1 docker run --rm -e D3 -e D4_NET \
    -v "$(dirname "$(pwd -W)/$o"):/samples:ro" static-helper-scan "/samples/$(basename "$o")" \
    >/dev/null 2>&1 && echo "flag $o"
done | wc -l
```
