# Toolchain image to compile bad-bpf's eBPF objects (.bpf.o) for STATIC analysis.
# No rootkit code is run here — we only clang-compile the kernel-side *.bpf.c into
# ELF objects so the static detectors can scan them. See build.sh for how it is used.
#
# clang/llvm  : compile *.bpf.c -> *.bpf.o (-target bpf)
# libbpf-dev  : provides <bpf/bpf_helpers.h>, bpf_tracing.h, bpf_core_read.h
# bpftool     : generate vmlinux.h from a kernel BTF (CO-RE needs it)
# git         : fetch the pinned bad-bpf source at build-run time
FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      clang llvm libbpf-dev bpftool git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
