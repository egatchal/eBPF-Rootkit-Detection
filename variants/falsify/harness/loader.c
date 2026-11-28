// loader.c — generic libbpf loader: open an eBPF object, load it, auto-attach
// every program in it (by SEC() name), then idle until signalled. It prints
// "LOADER_READY" once all programs are attached so the demo can time the victim.
//
// Generic on purpose: an evasion variant swaps falsify.bpf.o for variant.bpf.o
// and reuses this loader unchanged.
#include <stdio.h>
#include <signal.h>
#include <unistd.h>
#include <bpf/libbpf.h>

static volatile sig_atomic_t stop = 0;
static void on_signal(int _s) { (void)_s; stop = 1; }

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s <object.bpf.o>\n", argv[0]); return 2; }

    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (!obj) { fprintf(stderr, "open failed: %s\n", argv[1]); return 1; }

    if (bpf_object__load(obj)) {
        fprintf(stderr, "load/verify failed for %s\n", argv[1]);
        bpf_object__close(obj);
        return 1;
    }

    struct bpf_program *prog;
    bpf_object__for_each_program(prog, obj) {
        struct bpf_link *link = bpf_program__attach(prog);
        if (!link) {
            fprintf(stderr, "attach failed for program '%s'\n", bpf_program__name(prog));
            bpf_object__close(obj);
            return 1;
        }
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    printf("LOADER_READY\n");
    fflush(stdout);

    while (!stop) pause();
    bpf_object__close(obj);
    return 0;
}
