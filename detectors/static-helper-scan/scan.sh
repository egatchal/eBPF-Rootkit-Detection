#!/bin/sh
# static-helper-scan <file.bpf.o> — list helper calls per program, parsed from
# `llvm-objdump -dr` text only (no ELF library of ours, no kernel).
# A BPF call insn is opcode 0x85; src_reg (high nibble of byte 2) says what it is:
#   0 = helper (imm = helper id)   1 = bpf-to-bpf (imm = pc-relative)   2 = kfunc (imm = BTF id)
# LLVM <=15 emits kfunc/extern calls as src=1, imm=-1 plus an R_BPF_64_32 reloc naming the
# symbol; that combination is classified as kfunc/extern and named from the reloc.
set -eu
obj="${1:?usage: static-helper-scan <file.bpf.o>}"
TSV="${HELPERS_TSV:-/helpers.tsv}"
echo "== $obj"
llvm-objdump -dr "$obj" | awk -v tsv="$TSV" '
BEGIN { while ((getline l < tsv) > 0) { split(l, a, "\t"); nm[a[1]] = a[2] } }
/^Disassembly of section/ { sec=$4; sub(/:$/,"",sec); fn=""; next }
/^[0-9a-f]+ <.*>:$/ { l=$2; gsub(/[<>:]/,"",l); if (l !~ /^LBB/) fn=l; next }
/R_BPF_64_32/ && last != "" { txt[last] = "kfunc/extern call: " $NF " (not a helper)"; last=""; next }
$1 ~ /^[0-9]+:$/ {
  key = sec " [" fn "]"
  if (!(key in seen)) { seen[key]=1; order[++n]=key }
  last = ""
  if ($2 != "85") next
  src = substr($3,1,1); imm = $NF; c = ++cnt[key]
  if (src == "0") {
    id = imm+0; txt_ = sprintf("helper #%d %s", id, (id in nm)?nm[id]:"(unknown id)")
    if (id == 36 || id == 58) flag[key] = flag[key] " " nm[id]
  } else if (imm == "-1") { txt_ = "kfunc/extern call"; last = key SUBSEP c }
  else if (src == "1") txt_ = "bpf-to-bpf call (local function)"
  else txt_ = "kfunc call (BTF id " imm ", not a helper)"
  txt[key SUBSEP c] = txt_
  if (last != "") last = key SUBSEP c
}
END {
  for (i=1;i<=n;i++) { key=order[i]; print "  program " key
    if (!cnt[key]) print "    (no calls)"
    for (j=1;j<=cnt[key];j++) print "    " txt[key SUBSEP j]
    if (key in flag) { print "    !! FLAGGED:" flag[key]; tot++ } }
  print "  summary: " n " program(s), " tot+0 " with flagged helper (bpf_probe_write_user=36, bpf_override_return=58)"
}'
