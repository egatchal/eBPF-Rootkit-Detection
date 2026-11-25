# static-helper-scan — independent static helper scanner built on LLVM's BPF
# disassembler (llvm-objdump). No kernel, no root, no Go/cilium-ebpf.
FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends llvm gawk linux-libc-dev \
 && rm -rf /var/lib/apt/lists/*
# helper id -> name table, generated from the kernel uapi header's FN() mapper
# (enum order == helper id). Header and objdump are the only sources of truth.
COPY gen-helpers.sh /tmp/
RUN sh /tmp/gen-helpers.sh > /helpers.tsv && test "$(wc -l < /helpers.tsv)" -gt 150
COPY scan.sh /usr/local/bin/static-helper-scan
RUN chmod +x /usr/local/bin/static-helper-scan
ENTRYPOINT ["static-helper-scan"]
