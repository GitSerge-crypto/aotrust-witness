# aotrust-witness

The AOTrust Reference Witness for the append-only log (operated by AOTrust - not an independent third party; see WITNESS-MODEL.md).

A receipt signed by an issuer does not survive the issuer. What survives is an inclusion path against a
root that someone else checks and keeps. This repository is the smallest working version of that: it takes
the current root of the AOTrust log, verifies that the log was not rewritten (RFC 9162 consistency against
the previous checkpoint), signs the checkpoint with its own key, and optionally stamps it with
OpenTimestamps for an independent Bitcoin timestamp of the publication.

Nothing here touches money, and nothing here can change a receipt: the witness only signs what the log
already published.

## Status

**AOTrust Reference Witness.** The AOTrust Reference Witness is operated by AOTrust. It publishes
independently verifiable checkpoints for the transparency log. Its operation does not constitute
independent third-party observation. External operators can run their own witnesses using the
open-source implementation.

`witness.py`, `verify.py` and the checkpoint format are in this repository. The initial reference
checkpoints for anchors 111 and 112 were recorded on 26 November 2026. The reference witness resumed
observations on 19 December 2026 (anchor 125); regular scheduled observation was activated on the same
day (first scheduled run: 20 December 2026, 00:30 UTC). No continuous observation is claimed for the
intervening period. Confirmed regular operation is not claimed until the operational acceptance period
completes. See [WITNESS-MODEL.md](WITNESS-MODEL.md) for the operating model, status semantics and limits.

## Become a witness in five minutes

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install pynacl==1.6.2 opentimestamps-client==0.8.0

python witness.py keygen --out keys/witness.ed25519
python witness.py sign --api https://api.aotrust.link \
    --key keys/witness.ed25519 --out checkpoints/$(date -u +%F).json --ots
python verify.py checkpoints/$(date -u +%F).json
```

Then open a pull request with the checkpoint file and its `.ots` file. CI runs `verify.py` over the whole
chain, not only the new file.

`keygen` writes a base64 raw seed with mode `600` and prints the public key and `witness.id`
(the first 16 hex characters of `sha256(pubkey)`). The private key is ignored by git and must never be
committed.

`sign` normally publishes the latest anchor. `--anchor-seq <seq>` publishes a historical anchor instead;
this repository used it to seed the chain at anchor 111 before anchor 112 was published.

## OpenTimestamps: pending is normal

Right after `ots stamp` the status is `Pending confirmation in Bitcoin blockchain`. That is expected and is
not an error: the calendars accepted the file, and the Bitcoin block is still in the future.

`verify.py` treats that state as `PASS (pending)`. To collect the block later, run:

```sh
ots upgrade checkpoints/<date>.json.ots
```

Repeat about once a day until a block confirms. Upgrading needs an internet connection but no Bitcoin
node, no payment and no account. The checkpoint JSON is never edited after it is stamped; only the `.ots`
sidecar is upgraded.

Both reference checkpoints are confirmed in Bitcoin: `2026-11-25.json` in block 977712 and
`2026-11-26.json` in block 977703 (other calendar paths attest 977709 and 977716 for the second one).
`verify.py` reads that from `ots info`: a stamp carrying `BitcoinBlockHeaderAttestation(<block>)` is
reported as `PASS (confirmed)` without any network access. Checking the block header against the Bitcoin
chain is an extra step that needs a node and never fails the run.

## Verify

```sh
python verify.py checkpoints/2026-11-26.json
python verify.py checkpoints/2026-11-26.json --api https://api.aotrust.link
```

Checks, in order:

1. Recompute the canonical bytes without `signature` and verify Ed25519 with `witness.pubkey`.
2. If `prev_anchor_seq > 0`, find the previous checkpoint with the same `log_id` and verify the
   RFC 9162 consistency proof from its `tree_size`/`root` to this one. A missing file is `CHAIN_GAP`.
3. If `ots_file` is set, `ots info` must report the sha256 of the checkpoint file, and the stamp must be
   either pending or carry a Bitcoin block attestation. `verify.py` decides this from `ots info`; a
   confirmed block attestation passes even on a machine without a Bitcoin node, and checking its header
   against the Bitcoin chain is an extra step that needs a node.
4. With `--api`, compare the checkpoint with the live `/v1/anchor/status` when it is the latest anchor.
   An older anchor is valid history.

Exit status is `0` for PASS and `1` for FAIL. A failure prints one error code, for example
`SIGNATURE_FAILED`, `CONSISTENCY_FAILED`, `CHAIN_GAP`, `OTS_HASH_MISMATCH`, `OTS_FAILED` or
`ANCHOR_MISMATCH`.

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
  "prev_root": "ca6fda7958c36362f1c1bc36838b59dd37b72fe41427369420f4ceb0cd56ba11",
  "consistency": ["<hex>", "..."],
  "timestamp_utc": "2026-11-26T18:00:00Z",
  "witness": {"id": "<16 hex>", "alg": "ed25519", "pubkey": "<base64>"},
  "ots_file": "checkpoints/2026-11-26.json.ots",
  "signature": "<base64>"
}
```

The file is signed over its canonical bytes with the `signature` field removed (sorted keys, no
whitespace, UTF-8, no floating point numbers). `witness.id` is the first 16 hex characters of
`sha256(pubkey_raw)`. `consistency` is the RFC 9162 path from `prev_anchor_seq` to `anchor_seq`; the first
checkpoint has `prev_anchor_seq: 0`, `prev_root: null` and an empty `consistency` array.

After signing, and especially after an OpenTimestamps stamp, the file is never edited again: a new anchor
means a new file. `checkpoint.schema.json` describes the format.

## Machine-readable archive

`checkpoints/index.json` lists every checkpoint of this repository: date, file, sha256 of the file,
anchor_seq, tree_size, root, prev_anchor_seq, timestamp_utc, witness_id, and the .ots file with its
sha256. It is derived from the signed checkpoint files, carries no new signature or claim, and is
deterministic: rebuild it with `python3 build_index.py`; `python3 build_index.py --check` verifies that
the index matches the checkpoints (run in CI on every push). The chain can be walked from the index:
each entry's prev_anchor_seq equals the previous entry's anchor_seq.

## Limits

A witness signature proves that the log was consistent at a point in time and that the checkpoint existed.
It does not prove that the log is complete, and it does not make an issuer's statement true. Two witnesses
that disagree about the same root is a real signal; silence is not a proof.

This is not a second PDR anchor. The PDR format and its single NEAR anchor do not change; a checkpoint only
publishes an independent timestamp for an existing log root.

## License

MIT.
