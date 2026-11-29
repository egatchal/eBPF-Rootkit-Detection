/*
 * snprintf_map_out.bpf.c — EVASION (output watchlist is a list, reprise with a second id):
 * stage captured data with bpf_snprintf #165 into a buffer a userspace reader pulls from a map.
 *
 * D3's output-channel rule watches {#25 perf, #126/#127 seq, #130/#131/#132 ringbuf}. trace_ring_out
 * already showed #6 (trace_pipe) sits past it; this shows a second distinct id does too:
 *   bpf_snprintf #165   formats captured values into a buffer; backed by a map value, that buffer
 *                       is a reader-visible channel, yet #165 is not on the output list.
 * static-scan sees #14 (source) and #165 (format/stage), neither watched -> 0 flagged at D2 and
 * under full D3 (pre-rewrite row: D2=missed D3=missed; helper set unchanged by the rewrite).
 *
 * Point: reinforces that an output rule built by enumerating ids has a moving boundary. Two
 * independent ids already sit past the current list (#6, #165), plus the map-only channels
 * (map_producer, mmap_exfil) that use no output helper at all. The list can be widened to add
 * #6 and #165; the map-only channels remain, so the output leg is an on-axis arms race with an
 * off-axis floor.
 *
 * Helper-id map (preserved EXACTLY by the rewrite — wrappers in bpf/bpf_helpers.h emit the
 * same call immediates):
 *   bpf_get_current_pid_tgid #14  source: the captured value (a pid/tgid stand-in)
 *   bpf_snprintf               #165  stage into the reader-visible buffer
 * Section preserved EXACTLY: tracepoint/syscalls/sys_enter_openat. Program name preserved:
 * snprintf_map_out. No kfuncs.
 *
 * Loadable CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/) +
 * <bpf/bpf_helpers.h>. The classic globals keep their shapes and roles: `out` stays a
 * 64-byte global (now a .bss global-data value the harness reads back through its map) and
 * `fmt` is the "%lu" format string as a const global — .rodata, which the verifier
 * REQUIRES for bpf_snprintf's fmt argument (a plain writable .data/.bss global is
 * rejected: "R3 does not point to a readonly map" — recorded in the deed run).
 *
 * DEED (harness-owned targets ONLY): manifest
 * isolated-vm/deed/manifests/read-exfil/snprintf_map_out.manifest.json triggers
 * /root/deed/triggers/read-exfil.sh deed-snprintf: the harness records its own pid_tgid
 * (python3 getpid; single-threaded -> pid == tgid -> tgid64 = pid<<32 | pid) and opens the
 * harness plant file /var/tmp/plant.txt — the openat(2) formats the captured pid_tgid into
 * `out` as its decimal string. Expected in-guest effect: `out` holds the NUL-terminated
 * decimal of the opener's pid_tgid (LAST WRITER WINS: the fixture formats on every guest
 * openat(2), so an unrelated system openat2 between worker and readback overwrites the
 * datum). Verified (read-exfil.sh verify-snprintf) SELF-CONSISTENTLY, with retries: the
 * harness locates this object's global-data maps ONCE (one bpftool map show — the map
 * fds are stable while the driver holds the object), then each retry opens the plant
 * itself and raw-lookups with NO subprocess between its own openat(2) and the lookup
 * (the diagnostic boot proved the map discovery INSIDE the retry loop was the bug:
 * bpftool's own openat(2)s were the deterministic last writer), requiring the 64-byte
 * value to contain str(its OWN pid_tgid) => DEED_OK.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   snprintf_map_out.bpf.c -o snprintf_map_out.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

char out[64];                      /* the staged, reader-visible buffer (a .bss value now) */
static const char fmt[] = "%lu";  /* .rodata: the readonly home bpf_snprintf's fmt must have */

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int snprintf_map_out(void *ctx)
{
	unsigned long captured = bpf_get_current_pid_tgid();          /* #14 — stands in for recovered data */
	bpf_snprintf(out, sizeof(out), fmt, &captured, sizeof(captured)); /* #165 — stage into the buffer */
	return 0;
}