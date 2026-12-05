# linux kernel selftests/bpf (datapath subset)

- Project: https://github.com/torvalds/linux  (tools/testing/selftests/bpf/progs)
- Pinned tag: v6.8   commit: e8f897f4afef0031fe618a8e94127a0934896aba
- Build (per source, inside Docker image bad-bpf-build:latest, clang 14):
  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I. -I./progs -I/usr/include/x86_64-linux-gnu -c progs/<src>.c -o <out>.o
  (run from tools/testing/selftests/bpf)
- vmlinux.h generated from Docker host BTF: bpftool btf dump file /sys/kernel/btf/vmlinux format c > progs/vmlinux.h
- Kernel-side ELF objects only; no userspace / test-runner built.
- Curated diverse datapath subset (XDP adjust_tail/redirect, TC/cls_redirect, L4 load balancer,
  skb_load_bytes, direct packet data/data_end access, TCP syncookie, XDP synproxy).
- Built: 14  Failed: 0
