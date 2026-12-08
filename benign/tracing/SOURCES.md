# benign/tracing, real-world BCC libbpf-tools benchmark

Benign, production observability eBPF objects reproduced from BCC's `libbpf-tools`, for
scanning alongside the datapath benchmark under one watchlist. **Nothing here is executed**;
each object is clang-compiled only, then verdicted statically by the detector.

## Source

- **Repo:** `github.com/iovisor/bcc`
- **Commit:** `329c4922402e3963f6ecff947a22e4d8df423d6c`
- **Subtree:** `libbpf-tools/*.bpf.c`

## Build

Compiled in a Debian 12 (`debian:12-slim`) container, the cloned repo is treated as
untrusted: built in Docker, nothing run, build script kept separate and paths passed as args.

- **Compiler:** Debian `clang version 14.0.6`
- **Headers:** `libbpf-dev` 1:1.1.2-0+deb12u1 (`/usr/include/bpf/*`), the repo's bundled
  `libbpf-tools/x86/vmlinux.h` (a symlink to `x86/vmlinux_614.h`; materialized to real
  content for the Windows checkout), and local in-tree `*.bpf.h` / `*.h` headers.
- **Per-file command:**

  ```
  clang-14 -g -O2 -target bpf -D__TARGET_ARCH_x86 \
           -idirafter /usr/include/x86_64-linux-gnu \
           -Ix86/ -I. -c <tool>.bpf.c -o <tool>.bpf.o
  ```

  `-idirafter /usr/include/x86_64-linux-gnu` only resolves the system `<asm/*.h>` that clang
  omits from its search path under `-target bpf` (needed by the USDT `javagc`); it does not
  shadow the libbpf-dev or `vmlinux.h` includes.

## Result

**55 of 58** `*.bpf.c` compiled to `*.bpf.o` (one flat directory).

**3 skipped** (USDT/uprobe tools that need extra in-tree headers / macros):
`bashreadline`, `gethostlatency`, `memleak`.

This matches `results/false-positives-realworld.md`.

### 55 built objects

bindsnoop, biolatency, biopattern, biosnoop, biostacks, biotop, bitesize, cachestat,
capable, cpudist, cpufreq, drsnoop, execsnoop, exitsnoop, filelife, filetop, fsdist,
fsslower, funclatency, futexctn, hardirqs, javagc, klockstat, ksnoop, llcstat, mdflush,
mountsnoop, numamove, offcputime, oomkill, opensnoop, profile, readahead, runqlat,
runqlen, runqslower, sigsnoop, slabratetop, softirqs, softirqslower, solisten, statsnoop,
syncsnoop, syscount, tcpconnect, tcpconnlat, tcplife, tcppktlat, tcprtt, tcpstates,
tcpsynbl, tcptop, tcptracer, vfsstat, wakeuptime
