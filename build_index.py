#!/usr/bin/env python3
"""build_index.py: machine-readable archive index of witness checkpoints (R10).

Usage:
    python3 build_index.py            # (re)build checkpoints/index.json
    python3 build_index.py --check    # verify the existing index matches the checkpoints (exit 1 on drift)

The index is a derived, deterministic artefact: it lists every
checkpoints/<YYYY-MM-DD>.json with its sha256, anchor number, tree size, root
and chain link (prev_anchor_seq), plus the .ots file when present. It holds no
build timestamps, so rebuilding from the same checkpoints yields identical
bytes (safe to compare with --check in CI).

What the index is NOT: it carries no new signature and no new claims. The
checkpoint files remain the signed evidence (verify.py verifies each of them);
the index only makes the archive machine-readable and lets a verifier walk the
chain: each entry's prev_anchor_seq must equal the previous entry's anchor_seq.

Exit codes: 0 ok, 1 drift / inconsistency, 2 usage or missing directory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

INDEX_VERSION = "1.0"


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def build(repo: Path) -> dict:
    cps = sorted(f for f in (repo / "checkpoints").glob("*.json") if f.name != "index.json")
    entries = []
    problems: list[str] = []
    prev_seq = None
    log_id = None
    for f in cps:
        data = json.loads(f.read_text(encoding="utf-8"))
        if log_id is None:
            log_id = data.get("log_id")
        rel = f"checkpoints/{f.name}"
        ots = repo / (rel + ".ots")
        entry = {
            "date": f.stem,
            "file": rel,
            "sha256": sha256_file(f),
            "anchor_seq": data.get("anchor_seq"),
            "tree_size": data.get("tree_size"),
            "root": data.get("root"),
            "prev_anchor_seq": data.get("prev_anchor_seq"),
            "timestamp_utc": data.get("timestamp_utc"),
            "witness_id": (data.get("witness") or {}).get("id"),
            "ots_file": rel + ".ots" if ots.exists() else None,
            "ots_sha256": sha256_file(ots) if ots.exists() else None,
        }
        entries.append(entry)
        # chain sanity (reported, not hidden): prev link must match the previous checkpoint
        if prev_seq is not None and entry["prev_anchor_seq"] != prev_seq:
            problems.append(
                f"{f.name}: prev_anchor_seq={entry['prev_anchor_seq']} != previous anchor_seq={prev_seq}"
            )
        prev_seq = entry["anchor_seq"]
    index = {
        "index_version": INDEX_VERSION,
        "log_id": log_id,
        "count": len(entries),
        "checkpoints": entries,
    }
    if problems:
        raise SystemExit("INDEX CHAIN PROBLEMS:\n  " + "\n  ".join(problems))
    return index


def dumps(index: dict) -> str:
    return json.dumps(index, ensure_ascii=False, indent=2) + "\n"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="build/check checkpoints/index.json")
    ap.add_argument("--check", action="store_true", help="verify instead of write")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent),
                    help="witness repository root (default: script directory)")
    a = ap.parse_args(argv)
    repo = Path(a.repo)
    if not (repo / "checkpoints").is_dir():
        print(f"FAIL build_index: no checkpoints/ under {repo}")
        return 2
    index = build(repo)
    text = dumps(index)
    target = repo / "checkpoints" / "index.json"
    if a.check:
        if not target.is_file():
            print("FAIL build_index: checkpoints/index.json is missing (run build_index.py)")
            return 1
        if target.read_text(encoding="utf-8") != text:
            print("FAIL build_index: checkpoints/index.json is stale (run build_index.py)")
            return 1
        print(f"PASS build_index: index matches {index['count']} checkpoint(s)")
        return 0
    target.write_text(text, encoding="utf-8")
    print(f"build_index: wrote {target} ({index['count']} checkpoint(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
