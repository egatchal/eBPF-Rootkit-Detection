// Userspace loader for loadtime.bpf.o: attaches the two kprobes, prints "ARMED", then streams
// one line per event until SIGTERM/SIGINT:
//   BEGIN  seq=N pid=P comm=C prog=NAME
//   HELPER seq=N pid=P comm=C prog=NAME id=I name=bpf_xxx
// Exit codes: 2 open/load failure, 3 attach failure (nothing armed), 0 clean stop.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "loadtime.h"
#include "helper_names.h"

static volatile sig_atomic_t stop;
static void onsig(int s) { (void)s; stop = 1; }

static int handle(void *ctx, void *data, size_t len)
{
	const struct lt_event *e = data; (void)ctx;
	if (len < sizeof(*e)) return 0;
	if (e->type == LT_BEGIN)
		printf("BEGIN seq=%llu pid=%u comm=%s prog=%s\n", e->seq, e->pid, e->comm, e->name);
	else
		printf("HELPER seq=%llu pid=%u comm=%s prog=%s id=%d name=%s\n", e->seq, e->pid, e->comm,
		       e->name, e->id, (e->id >= 0 && e->id < HELPER_MAX && helper_names[e->id]) ? helper_names[e->id] : "unknown");
	fflush(stdout);
	return 0;
}

// Find the kallsyms name of check_helper_call: plain, or a compiler clone (.isra.N / .constprop.N).
static int find_sym(const char *base, char *out, size_t n)
{
	FILE *f = fopen("/proc/kallsyms", "r"); char l[256], a[32], t[8], s[200]; size_t bl = strlen(base);
	if (!f) return -1;
	out[0] = 0;
	while (fgets(l, sizeof l, f)) {
		if (sscanf(l, "%31s %7s %199s", a, t, s) != 3) continue;
		if (strncmp(s, base, bl) == 0 && (s[bl] == 0 || s[bl] == '.') && !strstr(s, ".cold")) {
			if (out[0] == 0 || s[bl] == 0) snprintf(out, n, "%s", s);
		}
	}
	fclose(f);
	return out[0] ? 0 : -1;
}

int main(int argc, char **argv)
{
	char sym[200];
	if (argc != 2) { fprintf(stderr, "usage: %s loadtime.bpf.o\n", argv[0]); return 64; }
	struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
	if (!obj) { fprintf(stderr, "ERROR: open %s failed\n", argv[1]); return 2; }
	if (bpf_object__load(obj)) { fprintf(stderr, "ERROR: load of monitor failed\n"); return 2; }
	struct bpf_program *p1 = bpf_object__find_program_by_name(obj, "on_bpf_check");
	struct bpf_program *p2 = bpf_object__find_program_by_name(obj, "on_check_helper_call");
	if (!p1 || !p2) { fprintf(stderr, "ERROR: programs missing\n"); return 2; }
	if (find_sym("check_helper_call", sym, sizeof sym)) { fprintf(stderr, "ERROR: check_helper_call not in kallsyms\n"); return 3; }
	if (!bpf_program__attach_kprobe(p1, false, "bpf_check")) { fprintf(stderr, "ERROR: attach bpf_check failed\n"); return 3; }
	if (!bpf_program__attach_kprobe(p2, false, sym)) { fprintf(stderr, "ERROR: attach %s failed\n", sym); return 3; }
	struct ring_buffer *rb = ring_buffer__new(bpf_object__find_map_fd_by_name(obj, "rb"), handle, NULL, NULL);
	if (!rb) { fprintf(stderr, "ERROR: ringbuf failed\n"); return 2; }
	signal(SIGTERM, onsig); signal(SIGINT, onsig);
	printf("ARMED probe=%s\n", sym); fflush(stdout);
	while (!stop) ring_buffer__poll(rb, 100);
	ring_buffer__poll(rb, 0);
	{ unsigned int k = 0; unsigned long long d = ~0ULL;
	  int fd = bpf_object__find_map_fd_by_name(obj, "drops");
	  if (fd < 0 || bpf_map_lookup_elem(fd, &k, &d)) d = ~0ULL;  // unreadable counts as failure
	  printf("DROPS %llu\n", d == ~0ULL ? 999999ULL : d); fflush(stdout); }
	return 0;
}
