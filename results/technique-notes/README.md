# technique-notes/, per-technique analyses (preserved from the pre-reorg layout)

Before the attack set was reorganized by goal (`variants/<baseline>/<subtype>/`), samples lived in
**technique** directories, each a chain family with its own analysis of *how* the evasion works.
Those analyses are preserved here; only the `.bpf.c` samples moved into the goal tree.

The attack set is two-dimensional: **goal** (what it achieves) × **technique** (how). The `variants/`
folders capture goal; these notes capture technique. Use `../corpus-index.md` to cross-reference a
sample's goal-home with its technique note.

| Note | Original dir | What it covers |
|------|--------------|----------------|
| `deep-read-chains.md` | `deep-read-chains/` | deep multi-hop read chains + composition patterns 6–8 |
| `read-composition-chains.md` | `read-composition-chains/` | the 5 base composition patterns (producer/consumer, toctou, iter) |
| `read-chain-blindspot.md` | `read-chain-blindspot/` | the `#112` sibling/attach/typed-load read evasions |
| `chain-variety.md` | `chain-variety/` | behavior spread (read/write/deny/kill/hide) |
| `onaxis-siblings.md` | `onaxis-siblings/` | the matched on-axis pairs (same effect, sibling helper evades) |
| `hide-dirent-*.md` | `hide-dirent/` | dirent hiding (reclen merge / truncate) |
| `hide-from-read-*.md` | `hide-from-read/` | hiding content from read |
| `falsify-*.md` | `falsify-file-read/` | the `#36` write wall + kfunc/seq evasions |
| `kfunc-blindspot.md` | `kfunc-blindspot/` | kfuncs are invisible to the helper-ID scan |
| `name-list-vs-capability.md` | *(2026-11-28 additions)* | 4 samples: id/name watchlists are point defenses, not capabilities |

Verdicts in these notes predate the full attack-set re-measure; where a verdict differs, the
authority is `../attack-labels.csv` (with `../archive/full-corpus-scan.md` as the earlier snapshot).
