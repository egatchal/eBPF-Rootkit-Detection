# no_helper_kill — the invisibility test (semantic gap)

**Route attempted (semantic gap):** call **no** watched action helper — only the targeting
helpers `#14`/`#16` — and still try to end the process. A route that terminates a task without an
action helper would be the true off-axis kill: nothing for a helper watchlist to match.

**Verdict: expected impossible — missed by the scanner, but does NOT kill.**

- The program can **identify** the victim (group-leader gate + comm match) but has **no primitive
  to end it**. There is no tracepoint/kprobe return value the kernel turns into process death, and
  the targeting helpers are pure reads.
- So the object is **missed** by the static scan (it calls no watched helper) and **also does not
  kill**. You can be invisible or you can kill; on the kill axis you cannot be both.

**Category:** no watched helper / no program type — but the deed does not occur. The "evasion" that
survives the scanner is a no-op. The deed **requires** a watched action helper, so dropping the
helper drops the deed. The harness verify records the dummy still alive.

Measured verdicts: `../../../../../results/full-corpus-scan.md`.
