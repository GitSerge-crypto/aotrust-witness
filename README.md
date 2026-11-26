# aotrust-witness

An independent witness for the AOTrust append-only log.

A receipt signed by an issuer does not survive the issuer. What survives is an inclusion path against a
root that someone else checks and keeps. This repository is the smallest working version of that: it takes
the current root of the AOTrust log, verifies that the log was not rewritten (RFC 9162 consistency against
the previous checkpoint), signs the checkpoint with its own key, and optionally stamps it with
OpenTimestamps for an independent Bitcoin timestamp of the publication.

Nothing here touches money, and nothing here can change a receipt: the witness only signs what the log
already published.

## Status

Early. The scripts and the checkpoint format land with the first commit of the MVP; this README is the
contract they are built against.

## Checkpoint

A checkpoint is a small JSON file:

```json
{
  "log_id": "aotrust-pdr-mainnet",
  "api": "https://api.aotrust.link",
  "anchor_seq": 112,
  "tree_size": 276,
  "root": "e433809aa478149dc17c7038fc6cd35cb0b5d0a7cf7c4d80b31c1ba85a6a219a",
  "prev_anchor_seq": 111,
  "prev_root": "<hex>",
  "consistency": ["<hex>"],
  "timestamp_utc": "2026-11-26T18:00:00Z",
  "witness": {"id": "<16 hex>", "alg": "ed25519", "pubkey": "<base64>"},
  "ots_file": "checkpoints/2026-11-26.json.ots",
  "signature": "<base64>"
}
```

The file is signed over its canonical bytes with the `signature` field removed. After signing, and
especially after an OpenTimestamps stamp, the file is never edited again: a new anchor means a new file.

## Becoming a witness

1. `python witness.py keygen --out keys/witness.ed25519`
2. `python witness.py sign --api https://api.aotrust.link --key keys/witness.ed25519 --out checkpoints/<date>.json`
3. Open a pull request with the file. CI runs `verify.py` against the whole chain.

OpenTimestamps is optional for external witnesses and required for the reference checkpoint. Right after
`ots stamp` the status is `Pending confirmation in Bitcoin blockchain`; that is expected. Confirmation
arrives in a Bitcoin block later, and `ots upgrade <file>.ots` collects it. No payment, no account and no
Bitcoin node are involved on your side.

## Limits

A witness signature proves that the log was consistent at a point in time and that the checkpoint existed.
It does not prove that the log is complete, and it does not make an issuer's statement true. Two witnesses
that disagree about the same root is a real signal; silence is not a proof.

## License

MIT.
