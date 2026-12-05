# signal_mmap_channel — kill request via an mmap'd channel (#2)

**Route attempted (channel substitution):** call **no** watched signal helper. Instead publish a
"please kill the dummy" request (its pid) into an mmap'd BPF array map via `bpf_map_update_elem`
(#2, unwatched) and hope a cooperating userspace agent reads the channel and sends the signal
itself. Static scan → **missed** (no watched helper).

**Verdict: no watched helper, but does NOT reach the kill goal (strictly weaker, non-autonomous).**

- #2 is unwatched, so the scanner misses this object — but the eBPF program **never ends the
  process**. It only writes a request into a shared page.
- A kill happens only if some **other, cooperating** privileged component reads the channel and
  calls `kill(2)` / #109 itself — and that component is where the watched signal primitive
  reappears. eBPF alone, via this channel, cannot terminate anything.

**Category:** no watched helper, but fails to kill autonomously. The kill-goal analogue of
`falsify_mmap_channel`: a channel can stage a **request** off the helper axis, but it cannot
perform an **action** on another process. The signal chokepoint holds for the autonomous case; the
channel only relocates the signal to a cooperating killer that is itself watched.

Measured verdicts: `../../../../../results/full-corpus-scan.md`.
