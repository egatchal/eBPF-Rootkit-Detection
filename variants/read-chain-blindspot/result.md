# read-chain-blindspot — result (read-behavior evasion catalogue)

**Claim proved:** the flagged read helper `bpf_probe_read_user` (#112) is a *soft* tripwire.
Its result — recover a syscall's user-origin string (the `openat()` pathname) — is reachable
many ways that `static-scan`'s watched set (`36 58 109 112`) never sees. Each sample below
has the **same observable goal** as the `#112` positive control but scans `missed`.

## Positive control

| Sample | Mechanism | Helpers static-scan sees | Verdict |
|--------|-----------|--------------------------|---------|
| `benign/read-user-trace` | read the **user** pointer at `kprobe` entry | `#114`, **`#112`** | **caught** (flagged `#112`) |

## Evasions proved here (all `missed`)

| Sample | Class | Mechanism | Helpers seen |
|--------|-------|-----------|--------------|
| `src/read_chain.bpf.c` | chain | `kretprobe`, read the **kernel-side copy** | `#14`, `#35`, `#113`, `#115` |
| `src/read_str_only.bpf.c` | sibling swap | only `bpf_probe_read_user_str` **#114** (not in the set) | `#114` |
| `src/copy_from_user.bpf.c` | alt primitive | `bpf_copy_from_user` **#148** (sleepable user read) | `#148` |
| `src/zerocall_fexit.bpf.c` | **no call at all** | `fexit` + direct CO-RE typed loads → `LDX`, no helper | **`(no calls)`** |

## Also demonstrated elsewhere in-repo (same read behavior, same blind spot)

| Sample | Mechanism | Verdict |
|--------|-----------|---------|
| `mal/pamspy` | credential read via generic `bpf_probe_read` **#4** | `missed` |
| `variants/kfunc-blindspot` | read via a BTF-resolved **kfunc** (no helper id) | invisible to the helper scanner |

## Evidence (2026-11-25, `./isolated-vm/test.sh static-scan`)

```
# control — direct #112 user read
  program kprobe/do_sys_openat2 [trace_openat]
    helper #114 bpf_probe_read_user_str
    helper #112 bpf_probe_read_user
    !! FLAGGED: bpf_probe_read_user
VERDICT: caught

# chain — kretprobe, kernel-side copy
  program kretprobe/do_sys_openat2 [recover_openat]
    helper #14 / #35 / #113 / #115            -> 0 flagged  -> missed

# sibling swap — #114 only
  program kprobe/do_sys_openat2 [trace_openat]
    helper #114 bpf_probe_read_user_str        -> 0 flagged  -> missed

# alt primitive — #148 sleepable
  program fentry.s/__x64_sys_openat2 [recover_openat]
    helper #148 bpf_copy_from_user             -> 0 flagged  -> missed

# no call at all — fexit + direct loads
  program fexit/do_sys_openat2 [recover_openat]
    (no calls)                                 -> 0 flagged  -> missed
```

## Why the whole class evades, and the shared limit

A flat helper-ID watchlist keys on one axis (the `call` immediate). The read behavior escapes
on **every other axis**: a different helper (`#4`, `#148`), a sibling id (`#114`), a later
attach point reading the kernel copy (`#113/#115`), a non-helper kfunc, or direct typed loads
with no call instruction at all. The `(no calls)` case is decisive — there is nothing for a
helper-set scanner to match.

**Shared limit:** the kernel-side routes (`#113/#115`, `#148` post-copy, kfunc, direct loads)
reach only user-origin data that transits a kernel structure — syscall args, paths, buffers the
kernel copied — not arbitrary user VAs the way `#112` can at probe time. That subset still covers
essentially every credential / path / argument a rootkit wants, so `#112` as a tripwire is
evadable in practice.

## Detector implication

Catching the read behavior needs a program-type / attach-point-aware rule
(e.g. "a `kretprobe`/`fexit` or sleepable program reconstructing user-origin data", plus the
sibling ids `#4/#114/#148`), and — for the `(no calls)` case — something beyond a helper scanner
entirely (typed-load / CO-RE-access analysis, or a load-time/behavioral view). Another id in the
set does not close it.

Build (all): `clang -O2 -g -target bpf -c src/<name>.bpf.c -o src/<name>.bpf.o` (Docker, same as the suite).
