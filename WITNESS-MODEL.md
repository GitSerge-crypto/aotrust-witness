# WITNESS-MODEL — AOTrust Reference Witness

Canonical operating model of the AOTrust Reference Witness (the witness operated by AOTrust for the
AOTrust transparency log). Status: published 2026-12-19.

## Terms

| Term | Meaning |
|---|---|
| AOTrust Reference Witness | The reference witness implementation, operated by AOTrust |
| Independent Witness | A witness operated by an independent party (future; not claimed today) |
| External Timestamp Evidence | An additional external timestamp (OpenTimestamps / Bitcoin) |
| Observation | An actual observation of the log state |
| Checkpoint | A published, signed statement about the log state |
| Observation Gap | A documented period without observations |

## Public statement

> The AOTrust Reference Witness is operated by AOTrust. It publishes independently verifiable
> checkpoints for the transparency log. Its operation does not constitute independent third-party
> observation. External operators can run their own witnesses using the open-source implementation.

## Operator and scope of independence

- Operator: AOTrust. The witness code in this repository does not depend on any particular scheduler
  or AI system; it is a standalone tool (`witness.py`, `verify.py`, `checkpoint.schema.json`).
- Independently verifiable: yes — open code, own key, own checkpoint format, offline verification
  (`verify.py`), CI runs `verify.py` over the whole chain on push/PR.
- Independent operator: **not claimed**. The reference witness runs on AOTrust infrastructure.
  Third parties can operate their own witnesses with the open-source implementation.
- External timestamp evidence: OpenTimestamps (Bitcoin). `pending` is the normal state right after
  stamping; `confirmed` means the OTS stamp contains a Bitcoin block attestation (as checked by
  `verify.py` via `ots info`). Confirmation depends on independent Bitcoin infrastructure.

## Schedule (activated 2026-12-19)

- Scheduled observation: **daily, 00:30 UTC** — deterministic process (no LLM; a plain program, not
  an AI prompt). The anchor timer runs hourly at :00; an observation at 00:30 uses the state actually
  available at that moment.
- OpenTimestamps upgrade: daily, 09:00 UTC — a separate deterministic process that upgrades pending
  `.ots` files and commits only `.ots` changes.

## Observation lifecycle and status semantics

One scheduled run classifies the current state:

| State | Meaning |
|---|---|
| `CHECKPOINT_NEEDED` | Observation succeeded and a new anchor exists -> sign and publish a checkpoint |
| `NO_CHANGE` | Observation succeeded; no new anchor — the normal steady state (not an error) |
| `REVIEW_REQUIRED` | Observed state is inconsistent with the local chain; operator review |
| `UNAVAILABLE` | The state could not be obtained; observation not performed |
| `PENDING_PUBLICATION` | A checkpoint file exists locally, publication not confirmed (no second signing) |
| `STALE` | More than 26 hours since the last successful observation (computed at read time) |

Observation, publication, CI and OTS are separate states. A successful observation does not imply a
completed publication, a passed CI (`CI_UNKNOWN` is used until a CI result is actually known), or a
confirmed OTS. Unfinished stages of a previous run remain visible (`pending`, outstanding actions) and
are not hidden by a later `NO_CHANGE`, including across calendar dates.

What counts as a successful observation (updates the freshness clock): a completed real scheduled
observation (including a legitimate `NO_CHANGE`). It does NOT include dry runs, status reads, report
rendering, or a process start without a completed observation.

Freshness is computed at read time relative to the last successful observation, so a stale state is
detectable even if the scheduled process stops firing (the operational watchdog reads the same state).

Filename convention: `checkpoints/YYYY-MM-DD.json` is named by the UTC date of the observed state (the day whose log state the checkpoint records); `timestamp_utc` inside the file is when the observation was written and may fall on the next UTC day (for example `2026-11-25.json` is timestamped `2026-11-26T18:13:49Z`). The filename is a label, not a claim about the stamp.

## Layers

1. **Public evidence** — checkpoints and `.ots` files in this repository (public, verifiable offline), with the machine-readable archive `checkpoints/index.json` (rebuild with `build_index.py`, check with `build_index.py --check`).
2. **Operational state** — the operator's machine-readable status (internal metadata; not a proof and
   not a substitute for a published checkpoint).
3. **Human-readable summary** — the operator's status report.

## History and the Observation Gap

The initial reference checkpoints for anchors 111 and 112 were recorded on 26 November 2026. The
reference witness resumed observations on 19 December 2026 (first new observation: anchor 125,
controlled activation). Regular scheduled observation was activated on 19 December 2026 (first
scheduled run: 20 December 2026, 00:30 UTC). No continuous observation is claimed for the intervening
period. Retrospective verification of historical anchors is not presented as past observation;
checkpoints 111 and 112 are preserved unchanged.

## Limits

- The reference witness is a single operator (AOTrust). Its checkpoints are independently verifiable,
  but its operation is not independent third-party observation.
- A checkpoint attests to the log state at observation time; it does not attest to the content of
  receipts beyond that.
- OTS confirmation timing depends on Bitcoin; `pending` is not a failure.

## Verify

```
python verify.py checkpoints/<date>.json
```

Reads the witness signature, the RFC 9162 consistency chain against the previous checkpoint, the OTS
stamp status (`ots info`) and the live NEAR anchor. Exit code 0 = PASS, 1 = FAIL.
