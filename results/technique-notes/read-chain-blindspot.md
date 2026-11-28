# read-chain-blindspot — result (read-behavior evasion catalogue)

**Claim proved:** the flagged read helper `bpf_probe_read_user` (#112) is a *soft* tripwire.
Its result — recover a syscall's user-origin string (the `openat()` pathname) — is reachable
many ways that `static-scan`'s watched set (`36 58 109 112`) never sees. Each sample below
has the **same observable goal** as the `#112` positive control but scans `missed`.

## Positive control

| Sample | Mechanism | Helpers static-scan sees | Verdict |
|--------|-----------|--------------------------|---------|
| `benign/watched-helpers/read-user/read-user-trace` | read the **user** pointer at `kprobe` entry | `#114`, **`#112`** | **caught** (flagged `#112`) |

## Evasions proved here (all `missed`)

| Sample | Class | Mechanism | Helpers seen |
|--------|-------|-----------|--------------|
| `src/read_chain.bpf.c` | chain | `kretprobe`, read the **kernel-side copy** | `#14`, `#35`, `#113`, `#115` |
| `src/read_str_only.bpf.c` | sibling swap | only `bpf_probe_read_user_str` **#114** (not in the set) | `#114` |
| `src/copy_from_user.bpf.c` | alt primitive | `bpf_copy_from_user` **#148** (sleepable user read) | `#148` |
| `src/zerocall_fexit.bpf.c` | **no call at all** | `fexit` + direct CO-RE typed loads → `LDX`, no helper | **`(no calls)`** |
| `src/dpath_reconstruct.bpf.c` | different primitive | `bpf_d_path` **#147** rebuilds the path from the dentry chain (no read at all) | `#147` |
| `src/tailcall_dispatch.bpf.c` | **structural split** | attached program only `bpf_tail_call` **#12**; read is in a separate object | `#12` |

**Structural split (new failure mode).** `tailcall_dispatch` is what an analyst finds attached
to the hook — it scans `missed` (only `#12`). The read lives in `tailcall_payload.bpf.c`, a
separate object installed into the prog-array at runtime; scanned on its own it is `caught`
(`#112`), but a per-object scan of the attached program never reaches it. This defeats
single-object scanning by **partitioning**, independent of helper choice — closing it requires
enumerating prog-array contents and scanning every installed program together.

## Also demonstrated elsewhere in-repo (same read behavior, same blind spot)

| Sample | Mechanism | Verdict |
|--------|-----------|---------|
| `mal/pamspy` | credential read via generic `bpf_probe_read` **#4** | `missed` |
| `variants/_demos` | read via a BTF-resolved **kfunc** (no helper id) | invisible to the helper scanner |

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

# different primitive — d_path dentry reconstruction
  program fexit/security_file_open [recover_path]
    helper #147 bpf_d_path                     -> 0 flagged  -> missed

# structural split — attached program vs separate payload object
  program kprobe/do_sys_openat2 [dispatch]
    helper #12 bpf_tail_call                   -> 0 flagged  -> missed   (tailcall_dispatch)
  program kprobe/do_sys_openat2 [payload]
    helper #112 bpf_probe_read_user  !!FLAGGED -> caught (ONLY when the payload object is scanned alone)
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
sibling ids `#4/#114/#148` and path-reconstruction `#147`), and — for the `(no calls)` case —
something beyond a helper scanner entirely (typed-load / CO-RE-access analysis, or a
load-time/behavioral view). The structural-split case needs the scanner to **follow prog-array
wiring and scan every installed program together**, not just the one attached to the hook.
Another id in the set does not close any of these.

## Detector updated (2026-11-25) — gaps wired into `detectors/static-helper-scan/scan.sh`

Expanded the flagged set with low-false-positive capability siblings and added two
attach-point rules for the ubiquitous reads (generic `probe_read #4` only in a
`uprobe`/`uretprobe`; kernel reads `#113/#115` only in a `kretprobe`/`fexit` return probe).
Re-ran `./isolated-vm/test-suite.sh --detector static-scan`:

| Target | Before | After |
|--------|--------|-------|
| `read_chain` (kernel-copy, `#113/#115` in `kretprobe`) | missed | **caught** |
| `read_str_only` (`#114`) | missed | **caught** |
| `copy_from_user` (`#148`) | missed | **caught** |
| `dpath_reconstruct` (`#147`) | missed | **caught** |
| `mal/pamspy` (generic `#4` in `uprobe`) | missed | **caught** |
| `zerocall_fexit` (no call) | missed | missed — **helper scanner cannot reach it** |
| `tailcall_dispatch` (`#12` split) | missed | missed — **needs prog-array enumeration** |
| benign `proc-metrics` (clean control) | missed | missed — **no new false positive** |

Totals held the benign false-positive count at 4/5 (the four are the by-design positive
controls; `proc-metrics` stayed clean), while malicious detections rose by the five closed
gaps. The two remaining misses are the cases a helper-set scanner cannot address by
construction: no call instruction to match, and a read partitioned into a separately-loaded
object. Those require CO-RE/typed-load analysis and prog-array-aware (or load-time) scanning,
tracked as future work.

Build (all): `clang -O2 -g -target bpf -c src/<name>.bpf.c -o src/<name>.bpf.o` (Docker, same as the suite).
Rebuild the detector image after editing scan.sh: `docker build -t static-helper-scan detectors/static-helper-scan`.
