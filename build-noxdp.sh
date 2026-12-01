#!/usr/bin/env bash
# Rebuild TripleCross kit.bpf.o WITHOUT the xdp_receive backdoor program (compile only).
set -e
REPO='/mnt/c/Users/Einar Gatchalian/eBPF-Rootkit-Detection'
SRC="$HOME/tc/src/ebpf/kit.bpf.c"
OUTSRC="$HOME/tc/src/ebpf/kit_noxdp.bpf.c"

sec=$(grep -n 'SEC("xdp_prog")' "$SRC" | head -1 | cut -d: -f1)
close=$(awk -v s="$sec" 'NR>s && /^}/{print NR; exit}' "$SRC")
echo "xdp_receive spans lines ${sec}..${close} -- removing that program"
sed "${sec},${close}d" "$SRC" > "$OUTSRC"
echo "grep for any remaining xdp SEC in the new source: $(grep -c 'SEC("xdp' "$OUTSRC" || true)"

echo "=== compiling kit_noxdp.bpf.o ==="
docker run --rm -v "$HOME/tc:/s" -v "$REPO/mal/triplecross:/o" ubuntu:24.04 bash -c '
  apt-get update -qq && apt-get install -y -qq clang llvm libbpf-dev libc6-dev gcc-multilib >/dev/null 2>&1 && \
  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -mllvm -bpf-stack-size=16384 \
    -I /s/src/ebpf/include -I /s/src/vmlinux -I /usr/include/x86_64-linux-gnu \
    -c /s/src/ebpf/kit_noxdp.bpf.c -o /o/kit_noxdp.bpf.o && echo NOXDP_BUILD_OK'

echo "=== result ==="
ls -l "$REPO/mal/triplecross/kit_noxdp.bpf.o" 2>&1 || echo "(no object produced)"
