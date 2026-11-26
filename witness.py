#!/usr/bin/env python3
"""Publish signed checkpoints of the AOTrust append-only log.

The witness fetches the current tree head, proves that the log has only
appended since the previous checkpoint (RFC 9162 consistency), signs the
checkpoint with an Ed25519 key, and optionally adds an OpenTimestamps
stamp (an independent Bitcoin timestamp of the published file).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from nacl.signing import SigningKey

LOG_ID = "aotrust-pdr-mainnet"
DEFAULT_API = "https://api.aotrust.link"
USER_AGENT = "aotrust-witness/1.0"
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class WitnessError(Exception):
    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code
        self.message = message


# ---------------------------------------------------------------------------
# Canonical serialization (JCS subset: sorted keys, no whitespace, UTF-8, no float)
# ---------------------------------------------------------------------------

def _reject_floats(value, path: str = "$") -> None:
    if isinstance(value, float):
        raise WitnessError("CANONICAL_FAILED", f"float at {path}")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise WitnessError("CANONICAL_FAILED", f"non-string key at {path}")
            _reject_floats(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _reject_floats(item, f"{path}[{index}]")


def canonical_bytes(obj: dict) -> bytes:
    _reject_floats(obj)
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def signing_payload(checkpoint: dict) -> bytes:
    return canonical_bytes({k: v for k, v in checkpoint.items() if k != "signature"})


# ---------------------------------------------------------------------------
# Merkle consistency (RFC 9162 section 2.1.4.2)
# ---------------------------------------------------------------------------

def hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def verify_consistency(
    old_size: int,
    new_size: int,
    old_root: bytes,
    new_root: bytes,
    proof: list[bytes],
) -> bool:
    if old_size == new_size:
        return old_root == new_root and not proof
    if old_size == 0:
        return not proof
    if new_size == 0 or old_size > new_size or not proof:
        return False

    path = list(proof)
    if old_size & (old_size - 1) == 0:
        path.insert(0, old_root)

    fn = old_size - 1
    sn = new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1

    fr = sr = path[0]
    for node in path[1:]:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            fr = hash_node(node, fr)
            sr = hash_node(node, sr)
            if not (fn & 1):
                while fn > 0 and not (fn & 1):
                    fn >>= 1
                    sn >>= 1
        else:
            sr = hash_node(sr, node)
        fn >>= 1
        sn >>= 1

    return fn == 0 and sn == 0 and fr == old_root and sr == new_root


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------

def read_seed(key_path: Path) -> bytes:
    try:
        seed = base64.b64decode(key_path.read_text(encoding="ascii").strip(), validate=True)
    except (OSError, ValueError) as exc:
        raise WitnessError("KEY_UNREADABLE", str(exc)) from exc
    if len(seed) != 32:
        raise WitnessError("KEY_INVALID", "expected 32-byte Ed25519 seed")
    return seed


def pubkey_of(seed: bytes) -> bytes:
    return SigningKey(seed).verify_key.encode()


def witness_id(pubkey: bytes) -> str:
    return hashlib.sha256(pubkey).hexdigest()[:16]


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

def http_get_json(url: str, timeout: int) -> dict:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:300]
        raise WitnessError("HTTP_ERROR", f"{exc.code} {url} {body}") from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise WitnessError("HTTP_ERROR", f"{url}: {exc}") from exc


def fetch_latest(api: str, timeout: int) -> dict:
    status = http_get_json(f"{api.rstrip('/')}/v1/anchor/status", timeout)
    latest = status.get("latest") or {}
    try:
        return {
            "anchor_seq": int(latest["anchor_seq"]),
            "size": int(latest["size"]),
            "root": str(latest["root"]).lower(),
        }
    except (KeyError, TypeError, ValueError) as exc:
        raise WitnessError("ANCHOR_UNKNOWN", f"bad status payload: {status}") from exc


def fetch_anchor_info(api: str, seq: int, latest: dict, timeout: int) -> dict:
    if seq == latest["anchor_seq"]:
        return latest
    if seq > latest["anchor_seq"]:
        raise WitnessError("ANCHOR_UNKNOWN", f"anchor {seq} is newer than latest")

    # The public API has no historical header endpoint, but its consistency
    # endpoint echoes the "to" header. Walk back until we find a known anchor.
    for lower in range(seq - 1, max(seq - 64, 0), -1):
        try:
            data = http_get_json(
                f"{api.rstrip('/')}/v1/anchor/consistency?from={lower}&to={seq}",
                timeout,
            )
        except WitnessError as exc:
            if " 400 " in exc.message or " 404 " in exc.message:
                continue
            raise
        target = data.get("to") or {}
        if target.get("anchor_seq") == seq:
            return {
                "anchor_seq": seq,
                "size": int(target["size"]),
                "root": str(target["root"]).lower(),
            }
    raise WitnessError("ANCHOR_UNKNOWN", f"cannot resolve anchor {seq}")


# ---------------------------------------------------------------------------
# Checkpoints on disk
# ---------------------------------------------------------------------------

def read_checkpoint(path: Path) -> dict | None:
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


def find_previous(checkpoint_dir: Path, log_id: str, target_seq: int, out_path: Path) -> dict | None:
    best: dict | None = None
    out_resolved = out_path.resolve()
    for path in sorted(checkpoint_dir.glob("*.json")):
        if path.resolve() == out_resolved:
            continue
        obj = read_checkpoint(path)
        if not obj or obj.get("log_id") != log_id:
            continue
        seq = obj.get("anchor_seq")
        if not isinstance(seq, int):
            continue
        if seq >= target_seq:
            raise WitnessError(
                "ANCHOR_ORDER",
                f"existing checkpoint {path.name} has anchor_seq {seq} >= {target_seq}",
            )
        if best is None or seq > best["anchor_seq"]:
            best = obj
    return best


def resolve_ots_bin() -> str:
    found = shutil.which("ots")
    if found:
        return found
    sibling = Path(sys.executable).with_name("ots")
    if sibling.exists():
        return str(sibling)
    raise WitnessError("OTS_NOT_FOUND", "the 'ots' command is not installed")


def run_ots(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [resolve_ots_bin(), *args],
        capture_output=True,
        text=True,
    )


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_keygen(args: argparse.Namespace) -> int:
    out = Path(args.out)
    if out.exists() and not args.force:
        raise WitnessError("KEY_EXISTS", f"{out} already exists (use --force to replace)")

    seed = secrets.token_bytes(32)
    pubkey = pubkey_of(seed)

    out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(base64.b64encode(seed).decode("ascii") + "\n")
    os.chmod(out, 0o600)

    print(f"pubkey: {base64.b64encode(pubkey).decode('ascii')}")
    print(f"witness.id: {witness_id(pubkey)}")
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    out = Path(args.out)
    if out.exists():
        raise WitnessError("CHECKPOINT_EXISTS", f"{out} already exists; checkpoints are frozen")

    seed = read_seed(Path(args.key))
    pubkey = pubkey_of(seed)
    log_id = args.log_id
    api = args.api.rstrip("/")

    latest = fetch_latest(api, args.timeout)
    target = args.anchor_seq if args.anchor_seq is not None else latest["anchor_seq"]
    info = fetch_anchor_info(api, target, latest, args.timeout)

    if not HEX64.match(info["root"]):
        raise WitnessError("ANCHOR_INVALID", f"bad root from API: {info['root']}")

    out.parent.mkdir(parents=True, exist_ok=True)
    previous = find_previous(out.parent, log_id, target, out)

    consistency: list[str] = []
    prev_anchor_seq = 0
    prev_root = None
    if previous is not None:
        prev_anchor_seq = int(previous["anchor_seq"])
        prev_root = str(previous["root"]).lower()
        prev_size = int(previous["tree_size"])
        if info["size"] < prev_size:
            raise WitnessError("CONSISTENCY_FAILED", "tree size moved backwards")

        response = http_get_json(
            f"{api}/v1/anchor/consistency?from={prev_anchor_seq}&to={target}",
            args.timeout,
        )
        proof_hex = response.get("proof")
        from_head = response.get("from") or {}
        to_head = response.get("to") or {}
        if not isinstance(proof_hex, list):
            raise WitnessError("CONSISTENCY_FAILED", "API returned no consistency proof")
        if (
            from_head.get("anchor_seq") != prev_anchor_seq
            or int(from_head.get("size", -1)) != prev_size
            or str(from_head.get("root", "")).lower() != prev_root
            or to_head.get("anchor_seq") != target
            or int(to_head.get("size", -1)) != info["size"]
            or str(to_head.get("root", "")).lower() != info["root"]
        ):
            raise WitnessError("CONSISTENCY_FAILED", "API heads do not match local checkpoint")

        try:
            proof = [bytes.fromhex(item) for item in proof_hex]
        except (TypeError, ValueError) as exc:
            raise WitnessError("CONSISTENCY_FAILED", f"bad proof encoding: {exc}") from exc

        if not all(len(node) == 32 for node in proof):
            raise WitnessError("CONSISTENCY_FAILED", "proof node is not 32 bytes")
        if not verify_consistency(
            prev_size,
            info["size"],
            bytes.fromhex(prev_root),
            bytes.fromhex(info["root"]),
            proof,
        ):
            raise WitnessError("CONSISTENCY_FAILED", "RFC 9162 proof does not verify")
        consistency = [item.lower() for item in proof_hex]

    checkpoint = {
        "log_id": log_id,
        "api": api,
        "anchor_seq": target,
        "tree_size": info["size"],
        "root": info["root"],
        "prev_anchor_seq": prev_anchor_seq,
        "prev_root": prev_root,
        "consistency": consistency,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "witness": {
            "id": witness_id(pubkey),
            "alg": "ed25519",
            "pubkey": base64.b64encode(pubkey).decode("ascii"),
        },
        "ots_file": None,
    }

    ots_path = Path(str(out) + ".ots")
    if args.ots:
        repo_root = Path(__file__).resolve().parent
        try:
            checkpoint["ots_file"] = str(ots_path.resolve().relative_to(repo_root))
        except ValueError:
            checkpoint["ots_file"] = str(ots_path)

    checkpoint["signature"] = base64.b64encode(
        SigningKey(seed).sign(signing_payload(checkpoint)).signature
    ).decode("ascii")

    payload = canonical_bytes(checkpoint) + b"\n"
    with out.open("xb") as handle:
        handle.write(payload)

    if args.ots:
        result = run_ots(["stamp", str(out)])
        if result.returncode != 0 or not ots_path.exists():
            raise WitnessError(
                "OTS_FAILED",
                (result.stderr or result.stdout or "ots stamp failed").strip(),
            )

    print(f"wrote: {out}")
    print(f"anchor_seq: {target}")
    print(f"tree_size: {info['size']}")
    print(f"root: {info['root']}")
    print(f"witness.id: {checkpoint['witness']['id']}")
    if args.ots:
        print("ots: stamped (pending confirmation is expected)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="create an Ed25519 witness key")
    keygen.add_argument("--out", required=True, help="key file (base64 32-byte seed, mode 600)")
    keygen.add_argument("--force", action="store_true", help="replace an existing key")
    keygen.set_defaults(func=cmd_keygen)

    sign = sub.add_parser("sign", help="sign the current (or a historical) anchor")
    sign.add_argument("--api", default=DEFAULT_API, help="anchor API base URL")
    sign.add_argument("--key", required=True, help="Ed25519 seed file")
    sign.add_argument("--out", required=True, help="checkpoint JSON to create")
    sign.add_argument("--ots", action="store_true", help="add an OpenTimestamps stamp")
    sign.add_argument(
        "--anchor-seq",
        type=int,
        default=None,
        help="publish a historical anchor instead of the latest one",
    )
    sign.add_argument("--log-id", default=LOG_ID, help="log identifier")
    sign.add_argument("--timeout", type=int, default=30, help="HTTP timeout in seconds")
    sign.set_defaults(func=cmd_sign)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except WitnessError as exc:
        print(exc.code, file=sys.stderr)
        if exc.message:
            print(exc.message, file=sys.stderr)
        return 2 if exc.code == "CONSISTENCY_FAILED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
