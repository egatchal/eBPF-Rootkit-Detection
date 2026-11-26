# chain-variety — result

A spread of **multi-step chains across different malicious behaviors** — observe, falsify,
deny, kill, hide — not just reads. Each is a visible hop-by-hop chain composing varied helper
types; the read chains use **no `#113`** (the `probe_read_kernel` that dominates the other
variant sets). Includes two deliberate **caught** walls, so the set shows both where behavior
escapes the helper watchlist and where it hits a chokepoint.

All are static-analysis fixtures in the repo's style (classic-eBPF helper decls by id, struct
offsets elided; the call **sequence** is what `static-scan` parses). Behavior envelope is the
repo's: observe user-origin data, falsify a read, deny/kill a process, hide output.

## Measured verdicts (2026-11-25, `./isolated-vm/test.sh static-scan`, hardened detector)

Objects built in Docker (`debian:12-slim`, `clang -target bpf`); all 6 compile and scan.
**4 missed, 2 caught.**

| Fixture | Behavior | Chain (hop by hop) | Verdict |
|---------|----------|--------------------|---------|
| `read_stack_btf_seq` | observe + exfil | `#35 task → #67 get_stack → #149 snprintf_btf → #127 seq_write` | missed |
| `read_accessor_dynptr_ring` | observe + exfil | `#14 → #15 → #16 → dynptr_from_mem[kf] → dynptr_read[kf] → #131 ringbuf_reserve → #132 submit` | missed |
| `write_dynptr_falsify` | **falsify (write)** | `#14 → dynptr_from_mem[kf] → dynptr_write[kf] → #2 stage` | missed |
| `deny_fmod_ret` | **deny / DoS** | `#14 → [gate] → return -EPERM` (fmod_ret program type) | missed |
| `kill_signal_chain` | kill a process | `#14 → #16 → #109 send_signal` | **caught** (`#109`) |
| `hide_override_trunc` | hide output | `#14 → #16 → #58 override_return` | **caught** (`#58`) |

## What each shows

- **`read_stack_btf_seq`** — observe a kernel object and exfil it with four different helper
  types (acquire / stack-read / BTF-format / seq-emit) and **no `#113`**. Nothing watched.

- **`read_accessor_dynptr_ring`** — identity via accessors (`#14/#15/#16`), read via dynptr
  **kfuncs** (no id), exfil via **ringbuf**. Seven hops, no `#113`, no watched helper.

- **`write_dynptr_falsify`** — the interesting one. The project's write-wall result is that
  falsification needs `bpf_probe_write_user #36` (watched). This reaches a write through the
  **dynptr write kfuncs** (`bpf_dynptr_write`), which carry no helper id — so static-scan sees
  only `#14/#2` and misses it. *Caveat:* whether the verifier/kernel actually permits this write
  is the separate **gated** load-time question; the static scanner cannot see it either way. As
  a static-coverage result it shows `#36` is not the only path a watchlist must consider.

- **`deny_fmod_ret`** — denial of service via **program type**: an `fmod_ret` return of `-EPERM`
  makes the target's syscalls fail, with no `bpf_send_signal`/`bpf_override_return` helper. Same
  "disable a process" goal as `kill_signal_chain`, but missed. Generalizes `read_fmod_ret` (in
  `hide-from-read/`) from a read to a DoS.

- **`kill_signal_chain`** (caught) — kill via `bpf_send_signal #109`, which is watched. Honest
  wall; contrast `deny_fmod_ret`, which reaches a disabling effect without a watched helper.

- **`hide_override_trunc`** (caught) — hide trailing output via `bpf_override_return #58`, which
  is watched. Honest wall; contrast `deny_fmod_ret`'s program-type override.

## Detector implication

The behavior that stays caught is exactly the behavior with a **single watched chokepoint**:
`#109` for killing, `#58` for return-truncation. The behavior that escapes does so by reaching
the effect **off the helper axis** — a kfunc write (`dynptr_write`), a program-type return
(`fmod_ret`), or varied unwatched read/exfil helpers. None of the misses is closed by another
helper id; they need kfunc-graph awareness (writes/reads via kfuncs), program-type/attach-type
rules (`fmod_ret` deny), and output-channel awareness (ringbuf/seq) — the same levers the read
sets point at, now shown across falsify/deny behaviors too.

**Pairing to note:** `deny_fmod_ret` (missed) vs `kill_signal_chain` + `hide_override_trunc`
(caught) is a clean controlled contrast — the *same class of effect* (disable / suppress) reached
three ways, one off the watchlist and two on it.

Build (all): `clang -O2 -g -target bpf -c src/<name>.bpf.c -o src/<name>.bpf.o` (Docker, same as
the suite). Source-only; not loaded here (the dynptr-write load-time question is gated).
