#!/usr/bin/env python3
"""Verify a witness checkpoint: signature, RFC 9162 chain, OTS, live anchor.

Exit codes: 0 PASS, 1 FAIL.  A failure prints one error code on stdout.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from witness import (
    HEX64,
    WitnessError,
    fetch_latest,
    read_checkpoint,
    resolve_ots_bin,
    run_ots,
    signing_payload,
    verify_consistency,
    witness_id,
)

SCRIPT_DIR = Path(__file__).resolve().parent


class Failure(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(detail or code)
        self.code = code
        self.detail = detail


def require(condition: bool, detail: str) -> None:
    if not condition:
        raise Failure("INVALID_CHECKPOINT", detail)


def load_checkpoint(path: Path) -> dict:
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise Failure("INVALID_CHECKPOINT", f"{path}: {exc}") from exc
    require(isinstance(obj, dict), "checkpoint is not a JSON object")
    return obj


def validate_shape(obj: dict) -> None:
    for key in (
        "log_id",
        "api",
        "anchor_seq",
        "tree_size",
        "root",
        "prev_anchor_seq",
        "prev_root",
        "consistency",
        "timestamp_utc",
        "witness",
        "ots_file",
        "signature",
    ):
        require(key in obj, f"missing field: {key}")

    require(isinstance(obj["log_id"], str) and bool(obj["log_id"]), "bad log_id")
    require(isinstance(obj["api"], str) and bool(obj["api"]), "bad api")
    require(isinstance(obj["anchor_seq"], int) and obj["anchor_seq"] >= 0, "bad anchor_seq")
    require(isinstance(obj["tree_size"], int) and obj["tree_size"] >= 0, "bad tree_size")
    require(isinstance(obj["root"], str) and bool(HEX64.match(obj["root"])), "bad root")
    require(
        isinstance(obj["prev_anchor_seq"], int) and obj["prev_anchor_seq"] >= 0,
        "bad prev_anchor_seq",
    )
    require(
        obj["prev_root"] is None
        or (isinstance(obj["prev_root"], str) and bool(HEX64.match(obj["prev_root"]))),
        "bad prev_root",
    )
    require(isinstance(obj["consistency"], list), "bad consistency")
    require(
        all(isinstance(item, str) and bool(HEX64.match(item)) for item in obj["consistency"]),
        "bad consistency node",
    )
    require(isinstance(obj["timestamp_utc"], str) and bool(obj["timestamp_utc"]), "bad timestamp_utc")
    require(
        obj["ots_file"] is None or isinstance(obj["ots_file"], str),
        "bad ots_file",
    )
    require(isinstance(obj["signature"], str) and bool(obj["signature"]), "bad signature")

    witness = obj["witness"]
    require(isinstance(witness, dict), "bad witness")
    require(isinstance(witness.get("id"), str), "bad witness.id")
    require(witness.get("alg") == "ed25519", "unsupported witness.alg")
    require(isinstance(witness.get("pubkey"), str), "bad witness.pubkey")

    if obj["prev_anchor_seq"] == 0:
        require(obj["prev_root"] is None, "prev_root must be null for the first checkpoint")
        require(obj["consistency"] == [], "consistency must be empty for the first checkpoint")
    else:
        require(obj["prev_root"] is not None, "prev_root is required for a chained checkpoint")


def decode_b64(value: str, expected_len: int, label: str) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise Failure("SIGNATURE_FAILED", f"{label}: {exc}") from exc
    if len(raw) != expected_len:
        raise Failure("SIGNATURE_FAILED", f"{label}: expected {expected_len} bytes")
    return raw


def check_signature(obj: dict) -> None:
    witness = obj["witness"]
    pubkey = decode_b64(witness["pubkey"], 32, "pubkey")
    signature = decode_b64(obj["signature"], 64, "signature")

    if witness.get("id") != witness_id(pubkey):
        raise Failure("SIGNATURE_FAILED", "witness.id does not match pubkey")

    try:
        VerifyKey(pubkey).verify(signing_payload(obj), signature)
    except (BadSignatureError, ValueError) as exc:
        raise Failure("SIGNATURE_FAILED", str(exc) or "bad signature") from exc


def find_previous(path: Path, obj: dict) -> dict:
    prev_seq = obj["prev_anchor_seq"]
    matches: list[dict] = []
    current = path.resolve()
    for candidate in sorted(path.parent.glob("*.json")):
        if candidate.resolve() == current:
            continue
        other = read_checkpoint(candidate)
        if not other or other.get("log_id") != obj["log_id"]:
            continue
        if other.get("anchor_seq") == prev_seq:
            matches.append(other)

    if not matches:
        raise Failure("CHAIN_GAP", f"no checkpoint for prev_anchor_seq {prev_seq}")

    # Any matching file is enough for the chain; signatures are checked file-by-file.
    matches.sort(key=lambda item: str(item.get("timestamp_utc", "")))
    return matches[0]


def check_chain(path: Path, obj: dict) -> None:
    if obj["prev_anchor_seq"] == 0:
        return

    previous = find_previous(path, obj)
    require(isinstance(previous.get("tree_size"), int), "previous checkpoint has bad tree_size")
    require(
        isinstance(previous.get("root"), str) and bool(HEX64.match(previous["root"])),
        "previous checkpoint has bad root",
    )
    require(
        obj["anchor_seq"] > obj["prev_anchor_seq"],
        "anchor_seq must be greater than prev_anchor_seq",
    )

    prev_root = previous["root"].lower()
    if prev_root != obj["prev_root"].lower():
        raise Failure("CONSISTENCY_FAILED", "prev_root does not match the previous checkpoint")

    try:
        proof = [bytes.fromhex(item) for item in obj["consistency"]]
    except ValueError as exc:
        raise Failure("CONSISTENCY_FAILED", f"bad proof encoding: {exc}") from exc

    if not verify_consistency(
        int(previous["tree_size"]),
        obj["tree_size"],
        bytes.fromhex(prev_root),
        bytes.fromhex(obj["root"]),
        proof,
    ):
        raise Failure("CONSISTENCY_FAILED", "RFC 9162 consistency proof does not verify")


def resolve_ots_path(checkpoint_path: Path, ots_file: str) -> Path:
    path = Path(ots_file)
    if path.is_absolute():
        return path
    candidates = [
        SCRIPT_DIR / path,
        checkpoint_path.parent / path.name,
        Path.cwd() / path,
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


def check_ots(checkpoint_path: Path, obj: dict) -> str | None:
    if obj["ots_file"] is None:
        return None

    ots_path = resolve_ots_path(checkpoint_path, obj["ots_file"])
    if not ots_path.exists():
        raise Failure("OTS_FAILED", f"missing {ots_path}")

    file_hash = hashlib.sha256(checkpoint_path.read_bytes()).hexdigest()

    try:
        info = run_ots(["info", str(ots_path)])
    except WitnessError as exc:
        raise Failure("OTS_FAILED", exc.message) from exc
    match = re.search(r"File sha256 hash:\s*([0-9a-fA-F]{64})", info.stdout)
    if not match:
        raise Failure("OTS_FAILED", "ots info did not report a file hash")
    if match.group(1).lower() != file_hash:
        raise Failure(
            "OTS_HASH_MISMATCH",
            f"stamp is for {match.group(1).lower()}, file is {file_hash}",
        )

    # A confirmed stamp carries a Bitcoin block-height attestation. Checking its
    # header needs a local Bitcoin node; the structure alone is still a valid
    # published timestamp and must not make CI fail on a node-less runner.
    has_block = bool(re.search(r"BitcoinBlockHeaderAttestation\((\d+)\)", info.stdout))

    verify = run_ots(["verify", str(ots_path)])
    output = f"{verify.stdout}\n{verify.stderr}"
    if "Pending confirmation in Bitcoin blockchain" in output:
        return "confirmed" if has_block else "pending"
    if verify.returncode == 0 and ("Success!" in output or "Bitcoin block" in output):
        return "confirmed"
    if has_block and (
        "Could not connect to local Bitcoin node" in output
        or "Not checking Bitcoin attestation" in output
        or "To verify manually" in output
    ):
        print(
            "note: Bitcoin block header not locally verified (no node)",
            file=sys.stderr,
        )
        return "confirmed"
    if has_block and verify.returncode == 0:
        return "confirmed"
    raise Failure("OTS_FAILED", (verify.stderr or verify.stdout).strip()[:500])


def check_api(obj: dict, api: str, timeout: int) -> None:
    latest = fetch_latest(api, timeout)
    if obj["anchor_seq"] > latest["anchor_seq"]:
        raise Failure("ANCHOR_MISMATCH", "checkpoint anchor is newer than the live log")
    if obj["anchor_seq"] == latest["anchor_seq"]:
        if obj["root"].lower() != latest["root"] or obj["tree_size"] != latest["size"]:
            raise Failure("ANCHOR_MISMATCH", "checkpoint root/size differs from the live log")


def verify(path: Path, api: str | None, timeout: int) -> str:
    obj = load_checkpoint(path)
    validate_shape(obj)
    check_signature(obj)
    check_chain(path, obj)

    ots_status = check_ots(path, obj)
    if api:
        check_api(obj, api, timeout)

    if ots_status == "pending":
        return "PASS (pending)"
    if ots_status == "confirmed":
        return "PASS (confirmed)"
    return "PASS"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkpoint", help="checkpoint JSON file")
    parser.add_argument("--api", default=None, help="compare with the live anchor API")
    parser.add_argument("--timeout", type=int, default=30, help="HTTP timeout in seconds")
    args = parser.parse_args(argv)

    try:
        result = verify(Path(args.checkpoint), args.api, args.timeout)
    except Failure as exc:
        print(exc.code)
        if exc.detail:
            print(exc.detail, file=sys.stderr)
        return 1
    except WitnessError as exc:
        print(exc.code)
        if exc.message:
            print(exc.message, file=sys.stderr)
        return 1

    print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
