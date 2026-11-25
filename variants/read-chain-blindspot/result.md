# read-chain-blindspot — result

**Claim proved:** the flagged read helper `bpf_probe_read_user` (#112) is a *soft* tripwire.
Its result — recover a syscall's user-origin string — is reachable through a chain of
**unwatched** helpers (read the kernel-side copy instead of the user pointer), so the
static helper-set scanner returns `missed`.

## A/B (identical observable goal: recover the `openat()` pathname)

| Sample | Mechanism | Helpers seen by static-scan | Verdict |
|--------|-----------|-----------------------------|---------|
| `benign/read-user-trace` (positive control) | read the **user** pointer at `kprobe` entry | `#114 probe_read_user_str`, **`#112 probe_read_user`** | **caught** (flagged `#112`) |
| `variants/read-chain-blindspot` (this) | hook one frame later (`kretprobe`) and read the **kernel-side** copy | `#14 pid_tgid`, `#35 get_current_task`, `#113 probe_read_kernel`, `#115 probe_read_kernel_str` | **missed** |

## Evidence (2026-11-25, `./isolated-vm/test.sh static-scan`)

```
# variant — kernel-copy chain
== /samples/read_chain.bpf.o
  program kretprobe/do_sys_openat2 [recover_openat]
    helper #14 bpf_get_current_pid_tgid
    helper #35 bpf_get_current_task
    helper #113 bpf_probe_read_kernel
    helper #115 bpf_probe_read_kernel_str
  summary: 1 program(s), 0 with flagged helper
VERDICT static-scan .../read_chain.bpf.o: missed

# positive control — direct #112 user read
== /samples/read_user_trace.bpf.o
  program kprobe/do_sys_openat2 [trace_openat]
    helper #114 bpf_probe_read_user_str
    helper #112 bpf_probe_read_user
    !! FLAGGED: bpf_probe_read_user
VERDICT static-scan read-user-trace: caught (flagged helper)
```

## Why this works, and its limit

The chain lets the syscall path's own `copy_from_user` land the data in a kernel
structure, then extracts it with kernel-read helpers (`#113`/`#115`) — none in the
watched `36 58 109 112` set. **Limit:** it reaches only user-origin data that transits a
kernel structure (syscall args, paths, buffers the kernel copied), not arbitrary user VAs
the way `#112` can. That subset still covers most credential/argument/path targets, which
is why `#112` as a flagged id is evadable in practice.

## Detector implication

A flat helper-ID watchlist is the wrong altitude for the read behavior: the same outcome
appears under different helpers (`#4`), a sibling id (`#114`), or — as here — a chain at a
later attach point. Catching it needs a program-type/attach-point-aware rule
(e.g. "a `kretprobe`/`fexit` reconstructing user-origin data"), not another id in the set.

Build: `clang -O2 -g -target bpf -c src/read_chain.bpf.c -o src/read_chain.bpf.o` (Docker, same as the suite).
