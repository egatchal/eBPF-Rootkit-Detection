/* read/argv-env/base — CAUGHT positive control.
 * The obvious way to read a target's argv: copy the argument strings straight from the target's
 * user stack with bpf_probe_read_user #112 (a watched helper), so this scans CAUGHT@D2. The
 * variant frag_args reaches the same argv off that axis by fragmenting a #113 kernel read across
 * objects. Classic-eBPF style; the user argv pointer/offset is elided.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: caught/caught):
 *   bpf_probe_read_user #112 — the one and only call (watched -> the D2 catch).
 * Section preserved EXACTLY: tracepoint/syscalls/sys_enter_execve (ctx is the CO-RE
 * trace_event_raw_sys_enter; args[0]=filename, args[1]=argv, args[2]=envp).
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot); the elided "user pointer"
 * becomes the real one — the execve'd filename string at args[0], genuine USER memory,
 * exactly what #112 is for. The stash is a libbpf .data global map (plain stores).
 *
 * DEED (manifest isolated-vm/deed/manifests/read-argv-env/base_argv.manifest.json):
 * trigger /root/deed/triggers/argv-env.sh base — the worker execve()s the harness binary
 * /usr/local/bin/argvdeedmarker (a copy of /bin/true the trigger installs). This program
 * user-reads the filename string, gates on the canary bytes (no new helpers), and stashes
 * it. Verified: the .data stash shows "argvdeedmarker" (argv-env.sh verify-base).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c base_argv.bpf.c -o base_argv.bpf.o */
#include "vmlinux-local.h"

static long (*bpf_probe_read_user)(void *dst, unsigned int size, const void *src) = (void *)112;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
char deed_argv[128] = "UNSET";
unsigned long deed_hit = 0;

__attribute__((section("tracepoint/syscalls/sys_enter_execve"), used))
int base_argv(void *ctx)
{
	struct trace_event_raw_sys_enter *e = ctx;
	char argv[128];
	int i, match;

	/* 112 — user read of the execve'd filename string (watched -> CAUGHT@D2) */
	bpf_probe_read_user(argv, sizeof(argv), (void *)e->args[0]);

	/* gate: only the harness canary path (byte compare, no new helpers) */
	match = 1;
	for (i = 0; i < 26; i++)                       /* "/usr/local/bin/argvdeed" */
		if (argv[i] != "/usr/local/bin/argvdeedmarker"[i]) { match = 0; break; }
	if (!match)
		return 0;

	for (i = 0; i < 127 && argv[i]; i++)
		deed_argv[i] = argv[i];
	deed_argv[i] = 0;
	deed_hit = 1;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
