# technique-notes/name-list-vs-capability

**Added 2026-11-28.** Four samples, one point: hardening a helper-ID scanner by adding more
**ids** or more kfunc **names** to a list only ever covers the list. The *capability* behind each
watched entry has siblings, alternate spellings, or a helper-free form that the list does not name.
Each sample below was built and scanned with `detectors/static-helper-scan` and confirmed MISSED
at **D2 and full D3** (`D3=1`).

## The four samples

| Sample | Goal | Watched thing it sidesteps | How | Verdict |
|---|---|---|---|---|
| `read/credentials/variants/vpid_task_typed` | read/creds | kfunc **name** `bpf_task_from_pid` (D3:kf) **and** read **id** `#113` (D3:kr) | acquire via sibling kfunc `bpf_task_from_vpid`; read via typed `LDX` loads (no call) | **M✗** |
| `read/exfil/variants/trace_ring_out` | read/exfil | output **id** set `{25,126,127,130,131,132}` (D3:out) | emit via `#6 bpf_trace_printk` → `trace_pipe`, an id not enumerated | **M** |
| `falsify/file-read/variants/dynptr_slice_falsify` | falsify | user-write **id** `#36` **and** kfunc **name** `bpf_dynptr_write` (D3:kf) | get a writable pointer via `bpf_dynptr_slice_rdwr` (name not on the list); typed `STX` store | **M** |
| `network/packet-tamper/variants/tc_skb_rewrite` | network | the entire tracing-helper watch set | work through the skb family `#26`/`#9` at the tc hook, a class the list never modeled | **M** |

## Why each is a *structural* gap, not a missing entry

- **`vpid_task_typed` is the sharpest.** It defeats two D3 lists at once. The acquire name
  (`bpf_task_from_vpid`) is listable, but the read is a typed load with **no call**, so no id
  rule can ever reach it. That is why it is `M✗` (unreachable by any helper rule), not merely `M`.
  Pairs with `read-chain-blindspot.md` (typed-load reads) and `kfunc-blindspot.md`.

- **`trace_ring_out` shows the output rule is an enumeration.** Add `#6` and the boundary just
  moves: `#177 trace_vprintk`, `#165 snprintf` to a reader-visible map, and plain-map channels
  (`map_producer`) sit one step past it. On-axis arms race, shown on the output leg → `M`.

- **`dynptr_slice_falsify` dents the one chokepoint.** Falsify was the attack set's hardest goal,
  the `#36` "wall" (`falsify-*.md`). D3 patched the one kfunc *name* (`bpf_dynptr_write`); the
  writable-pointer *capability* has other spellings (`bpf_dynptr_slice_rdwr`, other rdwr-slice
  kfuncs). Listable by name → `M`, but it shows the wall is a name, not a capability.

- **`tc_skb_rewrite` is a whole off-axis family.** The watch set models tracing-helper rootkits;
  networking programs (tc/xdp/sk_skb) reach their effect through the skb helper family the list
  never enumerated. Listable in principle (`M`), but it is an entire axis, and public samples
  (TripleCross, LinkPro) already operate there. Like exfil, the goal has **no watched helper at
  all** → zero baseline coverage by construction.

## Takeaway

Three of the four survive full D3 only because a list is finite; one (`vpid_task_typed`) survives
because its read has no call to list at all. The consistent lesson matches the README's
on-axis / off-axis split: on-axis entries can always be added at rising false-positive cost, and
off-axis forms (typed loads, a different program class) are unreachable by any watchlist. Cross-ref:
`../attack-surface.md`, `../archive/full-corpus-scan.md`, `read-chain-blindspot.md`, `kfunc-blindspot.md`,
`onaxis-siblings.md`.
