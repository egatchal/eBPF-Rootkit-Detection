# benign/

Benign eBPF programs that **legitimately use flagged helpers**.

These test whether a detector targets *intent* or just the *helper itself*. If a benign
program that uses a flagged helper for a legitimate purpose is also flagged, the detector
is matching on the helper rather than on malicious behavior (a false positive).

For each program, record:

- which flagged helper(s) it uses and why the use is legitimate,
- whether each detector flagged it (false positive) or passed it.
