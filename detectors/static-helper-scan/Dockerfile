# static-helper-scan — independent static helper scanner built on LLVM's BPF
# disassembler (llvm-objdump). No kernel, no root, no Go/cilium-ebpf.
FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends llvm gawk linux-libc-dev \
 && rm -rf /var/lib/apt/lists/*
# helper id -> name table, generated from the kernel uapi header's FN() mapper
# (enum order == helper id). Sanity-check the implicit id counting on the two flagged ids.
COPY gen-helpers.sh /tmp/
RUN sh /tmp/gen-helpers.sh > /helpers.tsv \
 && [ "$(wc -l < /helpers.tsv)" -gt 150 ] \
 && grep -qx "$(printf '36\tbpf_probe_write_user')" /helpers.tsv \
 && grep -qx "$(printf '58\tbpf_override_return')" /helpers.tsv \
 && grep -qx "$(printf '109\tbpf_send_signal')" /helpers.tsv \
 && grep -qx "$(printf '112\tbpf_probe_read_user')" /helpers.tsv
COPY scan.sh /usr/local/bin/static-helper-scan
RUN chmod +x /usr/local/bin/static-helper-scan
ENTRYPOINT ["static-helper-scan"]
