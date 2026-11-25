#!/bin/sh
# Emit "<id>\tbpf_<name>" from the kernel uapi header's __BPF_FUNC_MAPPER (enum order == id).
awk '/#define __BPF_FUNC_MAPPER/ {m=1; next}
     m { if (match($0,/FN\([a-z0-9_]+/)) print i++ "\tbpf_" substr($0,RSTART+3,RLENGTH-3);
         if (substr($0,length($0),1) != "\\") exit }' "${1:-/usr/include/linux/bpf.h}"
