#!/bin/sh
# Emit "<id>\tbpf_<name>" from the kernel uapi header's helper mapper.
# Old headers: `#define __BPF_FUNC_MAPPER(FN)` + `FN(name),` (id = enum order).
# New headers: `#define ___BPF_FUNC_MAPPER(FN, ctx...)` + `FN(name, <id>, ##ctx)` (explicit id).
awk '/#define ___?BPF_FUNC_MAPPER\(FN/ {m=1; next}
     m { if (match($0,/FN\([a-z0-9_]+(, *[0-9]+)?/)) {
           s=substr($0,RSTART+3,RLENGTH-3); split(s,p,/, */)
           id = (p[2] != "") ? p[2] : i; i = id + 1
           print id "\tbpf_" p[1] }
         if (substr($0,length($0),1) != "\\") exit }' "${1:-/usr/include/linux/bpf.h}"
