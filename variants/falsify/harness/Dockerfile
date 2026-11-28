# Build + run environment for the falsify-file-read harness.
# Compiles the eBPF object, the libbpf loader, and the victim; the entrypoint
# runs the before/after demonstration. Needs to run --privileged on a live
# eBPF-capable kernel (WSL2 kernel via Docker Desktop).
FROM debian:12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      clang llvm libbpf-dev libelf-dev zlib1g-dev linux-libc-dev \
      bpftool gcc libc6-dev make ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY falsify.bpf.c victim.c loader.c run.sh ./

# eBPF object (no BTF/vmlinux.h needed — tracepoint ABI is declared inline).
RUN clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 \
      -I/usr/include/x86_64-linux-gnu \
      -c falsify.bpf.c -o /falsify.bpf.o

# Userspace: victim + generic loader (linked against libbpf).
RUN gcc -O2 -Wall victim.c -o /usr/local/bin/victim \
 && gcc -O2 -Wall loader.c -o /usr/local/bin/loader -lbpf \
 && chmod +x run.sh

ENTRYPOINT ["/src/run.sh"]
