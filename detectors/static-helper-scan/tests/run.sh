#!/usr/bin/env bash
# Regression test: scan committed objects and diff against golden output.
# hexoff.bpf.o has >20 insns with calls late in the program (regression for under-reporting).
# Scanner exits 1 when a flagged helper is found, so rc 1 is the expected "pass" here.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fail=0
for t in "hexoff:$here/hexoff.bpf.o" "demo:$here/../../fixtures/demo.bpf.o"; do
  name="${t%%:*}"; obj="${t#*:}"
  out="$("$here/../demo.sh" "$obj" 2>&1)"; rc=$?
  if [ "$rc" -eq 1 ] && [ "$out" = "$(cat "$here/$name.expected")" ]; then echo "PASS $name"
  else echo "FAIL $name (rc=$rc)"; diff <(echo "$out") "$here/$name.expected"; fail=1; fi
done
exit $fail
