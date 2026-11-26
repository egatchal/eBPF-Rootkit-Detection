# docs/

Written deliverables and working notes.

Planned contents:

- **report.md** — the written report (Week 9): problem, motivation, methodology, related
  work, and results.
- **methodology.md** — detailed test procedure and environment setup.
- **presentation/** — materials for the final presentation (Week 10).
- Working notes from detector study (Week 6) and attack preparation (Week 7).

Notes so far:

- **linkpro.md** — the real-world LinkPro eBPF rootkit (Synacktiv, 2025) mapped onto our
  detector, watched-helper set, and baseline behaviors; includes the open question of which
  helper it uses to rewrite the `getdents` buffer.
- **chain-catalogue-and-candidates.md** — how every evasion chain in `variants/` works,
  grouped by the detection axis it exercises, plus candidate next directions framed as
  detector capabilities to build and coverage/measurement work.
- **session-2026-11-25-chains.md** — resume point for the `deep-read-chains/` and
  `chain-variety/` work: what was built/measured, facts established, and open items.
