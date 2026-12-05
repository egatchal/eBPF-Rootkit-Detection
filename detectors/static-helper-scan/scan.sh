#!/bin/sh
# static-helper-scan <file.bpf.o> — list helper calls per program, parsed from
# `llvm-objdump -dr` text only (no ELF library of ours, no kernel).
# A BPF call insn is opcode 0x85; src_reg (high nibble of byte 2) says what it is:
#   0 = helper (imm = helper id)   1 = bpf-to-bpf (imm = pc-relative)   2 = kfunc (imm = BTF id)
# LLVM <=15 emits kfunc/extern AND cross-section static calls as src=1, imm=-1 plus an
# R_BPF_64_32 reloc. We disambiguate by the reloc symbol: undefined (*UND*) in the symbol
# table => kfunc/extern; defined elsewhere => bpf-to-bpf into another section.
#
# Exit codes: 0 = no flagged helper; 1 = flagged helper present; 2 = tool/parse failure
# (objdump error, no programs, missing helper table, or self-check mismatch).
# Self-check: independently counts 0x85 opcodes per section from a raw `llvm-objdump -s`
# hexdump and requires it to equal the number of call insns the text parser saw.
set -eu
obj="${1:?usage: static-helper-scan <file.bpf.o>}"
TSV="${HELPERS_TSV:-/helpers.tsv}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
fail() { echo "!! static-helper-scan: $*" >&2; exit 2; }

[ -r "$TSV" ] || fail "helper table $TSV missing/unreadable"
llvm-objdump -dr "$obj" > "$tmp/dis" 2> "$tmp/err" || { cat "$tmp/err" >&2; fail "llvm-objdump -dr failed on $obj"; }
llvm-objdump -t "$obj" > "$tmp/sym" 2>/dev/null || : > "$tmp/sym"
grep '\*UND\*' "$tmp/sym" | awk '{print $NF}' > "$tmp/und" || :

# D3 hardening rules — OPT-IN (default off, so the scanner stays at D2). Each is a separate
# toggle so the TP-gain / FP-cost of each lever can be measured independently; D3=1 enables all.
#   D3_PROGTYPE  flag fmod_ret return-override program type (no helper)
#   D3_OUTPUT    flag output/exfil channels (perf 25, seq 126/127, ringbuf 130/131/132)
#   D3_KREAD     flag kernel reads (113/115) at ANY attach, not just return probes
#   D3_KFUNC     flag dangerous kfuncs by name (dynptr_write, dynptr_from_mem, task_from_pid)
d3pt="${D3_PROGTYPE:-0}"; d3out="${D3_OUTPUT:-0}"; d3kr="${D3_KREAD:-0}"; d3kf="${D3_KFUNC:-0}"
if [ "${D3:-0}" = 1 ]; then d3pt=1; d3out=1; d3kr=1; d3kf=1; fi
# D4_NET — OPT-IN: flag datapath packet read/write helpers (skb/xdp). Measures the
# true-positive gain on network-tamper fixtures and the false-positive cost on benign
# tc/XDP tools when the watchlist is widened onto the network axis.
d4net="${D4_NET:-0}"

echo "== $obj"
awk -v tsv="$TSV" -v undf="$tmp/und" -v cntf="$tmp/cnt" \
    -v d3pt="$d3pt" -v d3out="$d3out" -v d3kr="$d3kr" -v d3kf="$d3kf" -v d4net="$d4net" '
BEGIN {
  n0 = 0
  while ((r = (getline l < tsv)) > 0) { split(l, a, "\t"); nm[a[1]] = a[2]; n0++ }
  if (r < 0 || n0 < 150) { print "!! helper table unreadable/short" > "/dev/stderr"; exit 3 }
  while ((getline u < undf) > 0) und[u] = 1
  # Watched set = the ControlPlane / LF eBPF Security Threat Model capabilities PLUS the
  # low-false-positive capability SIBLINGS that reach the same effect (see
  # ../../variants/read-chain-blindspot/ for the evasions these close):
  #   write_user(36); override_return(58);
  #   signal: send_signal(109), send_signal_thread(117);
  #   user read: probe_read_user(112), probe_read_user_str(114),
  #              copy_from_user(148), copy_from_user_task(191);
  #   path reconstruction: d_path(147).
  # Generic probe_read(4) and kernel reads(113/115) are UBIQUITOUS in benign tracing, so
  # they are NOT flat-flagged; instead they are flagged only in a telling attach context
  # (CTX[] below): generic read inside a uprobe/uretprobe (user-memory read evading #112),
  # kernel read inside a kretprobe/fexit return probe (kernel-copy reconstruction). Cases
  # with NO call to match — the (no calls) CO-RE read and the tail_call(12) prog-array split
  # — are out of reach of a helper scanner by construction and stay missed by design.
  nflag = split("36 58 109 112 114 117 147 148 191", FO, " ")
  for (k = 1; k <= nflag; k++) FLAG[FO[k]] = 1
  # D3 sets (only consulted when the matching toggle is on)
  nout = split("25 126 127 130 131 132", OO, " ")          # perf / seq / ringbuf output
  for (k = 1; k <= nout; k++) OUT[OO[k]] = 1
  ndk = split("bpf_dynptr_write bpf_dynptr_from_mem bpf_task_from_pid", DK, " ")  # danger kfuncs
  for (k = 1; k <= ndk; k++) DKF[DK[k]] = 1
  # D4_NET set: datapath packet read/write helpers (skb_store_bytes 9, l3/l4_csum 10/11,
  # skb_load_bytes 26, xdp_adjust_tail 65, skb_load_bytes_relative 68)
  nnet = split("9 10 11 26 65 68", NE, " ")
  for (k = 1; k <= nnet; k++) NET[NE[k]] = 1
}
/^Disassembly of section/ { sec=$4; sub(/:$/,"",sec); fn=""; next }
/^[0-9a-f]+ <.*>:$/ { l=$2; gsub(/[<>:]/,"",l); if (l !~ /^LBB/) fn=l; next }
/R_BPF_/ { if (last != "") { s=$NF
    txt[last] = (s in und) ? "kfunc/extern call: " s " (undefined symbol; not a helper)" \
                           : "bpf-to-bpf call into another section: " s
    if (d3kf == "1" && (s in DKF)) { split(last, pp, SUBSEP); flag[pp[1]] = flag[pp[1]] " " s "[kfunc-cap]" }
    last="" } next }
$1 ~ /^[0-9a-f]+:$/ && $2 ~ /^[0-9a-f][0-9a-f]$/ {
  key = sec " [" fn "]"
  if (!(key in seen)) { seen[key]=1; order[++n]=key; keysec[key]=sec }
  last = ""
  if ($2 != "85") next
  src = substr($3,1,1); c = ++cnt[key]; seccalls[sec]++
  # imm from the raw bytes ($6..$9 little-endian, signed): immune to objdump printing it as
  # decimal (LLVM 14) or hex "call 0x24" (LLVM 19).
  iv = strtonum("0x" $9 $8 $7 $6); if (iv >= 2147483648) iv -= 4294967296; imm = iv ""
  if (src == "0") {
    id = iv; t = sprintf("helper #%d %s", id, (id in nm)?nm[id]:"(unknown id)")
    if (id in FLAG) flag[key] = flag[key] " " nm[id]
    # attach-point rules for the ubiquitous reads (flagged only in a telling context)
    else if (id == 4 && sec ~ /^uprobe\/|^uretprobe\//)
      flag[key] = flag[key] " " nm[id] "[generic-read-in-uprobe]"
    else if ((id == 113 || id == 115) && sec ~ /^kretprobe\/|^fexit\//)
      flag[key] = flag[key] " " nm[id] "[kernel-copy-read-in-return-probe]"
    else if (d3kr == "1" && (id == 113 || id == 115))
      flag[key] = flag[key] " " nm[id] "[any-attach-kread]"
    else if (d3out == "1" && (id in OUT))
      flag[key] = flag[key] " " ((id in nm)?nm[id]:("#" id)) "[output-channel]"
    else if (d4net == "1" && (id in NET))
      flag[key] = flag[key] " " ((id in nm)?nm[id]:("#" id)) "[network-helper]"
  } else if (imm == "-1") { t = "extern call (reloc not seen)"; last = key SUBSEP c }
  else if (src == "1") t = "bpf-to-bpf call (local function)"
  else t = "kfunc call (BTF id " imm ", not a helper)"
  txt[key SUBSEP c] = t
}
END {
  for (i=1;i<=n;i++) { key=order[i]; print "  program " key
    if (!cnt[key]) print "    (no calls)"
    for (j=1;j<=cnt[key];j++) print "    " txt[key SUBSEP j]
    if (d3pt == "1" && keysec[key] ~ /^fmod_ret\//) flag[key] = flag[key] " fmod_ret[prog-type]"
    if (key in flag) { print "    !! FLAGGED:" flag[key]; tot++ } }
  desc = ""; for (k = 1; k <= nflag; k++) desc = desc (k > 1 ? ", " : "") nm[FO[k]] "=" FO[k]
  print "  summary: " n " program(s), " tot+0 " flagged (" desc "; +context: probe_read in uprobe, kernel-read in return-probe)"
  for (s in seccalls) print s "\t" seccalls[s] > cntf
  close(cntf)
  if (n == 0) exit 4
  exit (tot > 0) ? 1 : 0
}' "$tmp/dis" > "$tmp/out" && rc=0 || rc=$?
cat "$tmp/out"
[ "$rc" -le 1 ] || fail "parser failed (awk rc=$rc; 4 = zero programs found)"

# --- self-check: raw-byte opcode count per section vs parsed call count ---
: > "$tmp/cnt.touch"; [ -f "$tmp/cnt" ] || : > "$tmp/cnt"
secs="$(sed -n 's/^Disassembly of section \(.*\):$/\1/p' "$tmp/dis")"
bad=0
echo "$secs" | while IFS= read -r s; do
  [ -n "$s" ] || continue
  raw=$(llvm-objdump -s -j "$s" "$obj" 2>/dev/null | awk '
    /^ [0-9a-f]+ / { off=strtonum("0x" $1); line=""; for (i=2;i<=5 && i<=NF;i++) { if ($i ~ /^[0-9a-f]+$/ && length($i)<=8) line = line $i }
      for (p=1; p<=length(line); p+=2) { b=(off + (p-1)/2); if (b % 8 == 0 && substr(line,p,2)=="85") c++ } }
    END { print c+0 }') || raw=ERR
  parsed=$(awk -F'\t' -v s="$s" '$1==s {print $2}' "$tmp/cnt"); parsed=${parsed:-0}
  echo "  self-check [$s]: raw 0x85 opcodes=$raw parsed calls=$parsed"
  [ "$raw" = "$parsed" ] || echo MISMATCH >> "$tmp/bad"
done
[ ! -s "$tmp/bad" ] || fail "SELF-CHECK MISMATCH: parser under/over-counted calls vs raw bytes (objdump format drift?)"
exit "$rc"
