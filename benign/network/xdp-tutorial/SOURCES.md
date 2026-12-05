# xdp-tutorial

- Project: https://github.com/xdp-project/xdp-tutorial
- Pinned commit: 4e2bf5658434e8ae12f281b9b182bb188766a319
- Build (per source, inside Docker image bad-bpf-build:latest, clang 14):
  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I./common -I./headers -I/usr/include/x86_64-linux-gnu -c <src>.c -o <out>.o
- vmlinux.h generated from Docker host BTF: bpftool btf dump file /sys/kernel/btf/vmlinux format c
- Kernel-side ELF objects only; no userspace loaders built.
- Object names: <relative_dir>__<srcbasename>.o
- Built: 16  Failed: 0
