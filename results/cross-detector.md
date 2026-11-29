# Cross-detector coverage — the same corpus through more than one detector

Measured 2026-11-28. The full 82-fixture evasion corpus scanned under every detector that can
produce a verdict on **static, source-only** objects. `caught` = flagged; `missed` = not flagged.

## Which detectors can verdict this corpus

| Detector | Kind | Verdicts this corpus? | Why |
|---|---|---|---|
| **ebpfkit-monitor** (G. Fournier) | static ELF helper scan, external | **yes** | disassembles the object; no load needed |
| **static-helper-scan D2** (ours) | static helper scan + context rules | **yes** | our instrument, baseline watchlist |
| **static-helper-scan D3** (ours) | D2 + 4 hardening rules | **yes** | our instrument, hardened |
| bpftool / tracee / loadtime | runtime / load-time, in-VM | **no (⊘)** | need the program to **load in a kernel**; these fixtures are source-only with offsets elided, not built to load — ⊘ by construction (itself a finding) |

The runtime detectors are not a coverage column over this corpus: a real runtime measurement needs
*loadable* programs. The benign corpus loads (demonstrated, `isolated-vm/demo.sh`); the live rootkit
is the gated, operator-run step. See `live-rootkit-testbed.md`.

## Coverage over the 82-fixture corpus

| Detector | Watch set | Caught | of 82 |
|---|---|:--:|:--:|
| **ebpfkit-monitor** | `#36`, `#58` (BpfProbeWriteUser, BpfOverrideReturn) | **9** | 11% |
| **static-scan D2** | `#36 #58 #109 #112 #113 #115 #148` + attach-point context | **22** | 27% |
| **static-scan D3** | D2 + program-type / output-channel / any-attach-kread / kfunc-capability | **50** | 61% |
| *(survive all)* | — | **32** | 39% |

ebpfkit-monitor catches: `falsify` `falsify_payload` `base_deny` `deny_payload`
`getdents_reclen_merge` `getdents_truncate` `read_overwrite` `read_truncate` `hide_override_trunc`
— exactly the fixtures that emit `#36` or `#58`.

## The finding — strict nesting

```
ebpfkit-monitor (9)  ⊂  static-scan D2 (22)  ⊂  static-scan D3 (50)  ⊂  [all 82]
```

Every detector's catches are a **proper subset** of the next-wider one's. That matters three ways:

1. **The shipped external tool is the weakest point on the curve.** ebpfkit-monitor watches only the
   two "write/override" helpers, so it catches only the most obvious 11% — it is effectively the
   **D0** baseline. Our baseline D2 already more than doubles that (22) just by widening the watch
   set and adding attach-point context; D3's rules roughly double it again (50).
2. **More watching = more coverage, on the same corpus, with no detector winning.** The curve rises
   9 → 22 → 50 but never reaches 82. The 32 survivors are off the helper axis entirely, so *no*
   watchlist on this axis — however wide — reaches them (`full-corpus-scan.md`, `offaxis-parity.md`).
3. **The gains are not free.** Each widening step adds false positives on the benign corpus
   (`d3-hardening.md`): the external tool's narrow set is also the *cheapest* in false positives,
   and D3's coverage is bought with ordinary-tracer flags. The cross-detector curve is really a
   cost/coverage trade, not a free ride up and to the right.

## Reproduce

```sh
# ebpfkit-monitor over the whole corpus (Docker, no VM)
docker run --rm -v "$(pwd -W):/w:ro" -w /w --entrypoint sh ebpfkit-monitor -c '
  for o in $(find variants -name "*.bpf.o"); do
    r=$(ebpfkit-monitor report --asset "/w/$o" 2>/dev/null)
    echo "$(echo "$r" | grep -qE "BpfProbeWriteUser|BpfOverrideReturn" && echo caught || echo missed) $(basename "${o%.bpf.o}")"
  done'

# static-scan D2 / D3 over the whole corpus: see full-corpus-scan.md → Reproduce
# one detector vs one target, uniform verdict:  ./isolated-vm/test.sh <detector> <target>
```
