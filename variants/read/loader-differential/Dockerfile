# Build + show environment for the R4 (load-time-introduced code) fixture.
# Compiles the benign disk object and the patch loader, then the entrypoint prints
# the disk-clean / load-time-flagged differential. The show path loads nothing and
# needs no privilege; the gated --arm load is an operator step on the disposable VM.
FROM debian:12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      clang llvm libbpf-dev libelf-dev zlib1g-dev linux-libc-dev \
      gcc libc6-dev ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY loadtime_inject.bpf.c patch_loader.c show.sh ./

# Benign disk object (no BTF/vmlinux.h needed — kprobe ABI via bpf_tracing.h).
RUN clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 \
      -I/usr/include/x86_64-linux-gnu \
      -c loadtime_inject.bpf.c -o /loadtime_inject.bpf.o

# The load-time injector (linked against libbpf).
RUN gcc -O2 -Wall patch_loader.c -o /usr/local/bin/patch_loader -lbpf \
 && chmod +x show.sh

ENTRYPOINT ["/src/show.sh"]
