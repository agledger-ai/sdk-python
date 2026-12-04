"""Pin the vendored conformance corpus (testdata/conformance).

The corpus is the contract with the Server: every fixture is real Server
output, and it changes only through a deliberate regeneration, never by hand.
The lock records a sha256 per corpus file, SPEC.md included, and the
manifest's provenance (which Server release produced it). The test suite runs
the check, so a fixture edit that skips the lock rewrite fails, naming the
files that drifted.

Usage:
    python scripts/corpus_lock.py           rewrite the lock (after a regeneration)
    python scripts/corpus_lock.py --check   verify; exit 1 on drift
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

CORPUS_DIR = Path(__file__).resolve().parents[1] / "testdata" / "conformance"
LOCK_PATH = CORPUS_DIR / "CORPUS-LOCK.json"
EXCLUDED = frozenset({"CORPUS-LOCK.json"})


def compute_lock(corpus_dir: Path = CORPUS_DIR) -> dict[str, Any]:
    files = {
        rel: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(corpus_dir.rglob("*"))
        if p.is_file() and (rel := p.relative_to(corpus_dir).as_posix()) not in EXCLUDED
    }
    manifest = json.loads((corpus_dir / "manifest-export.json").read_text())
    return {"provenance": manifest.get("provenance"), "files": dict(sorted(files.items()))}


def drift(corpus_dir: Path = CORPUS_DIR) -> list[str]:
    """What differs between the corpus and its lock, one line per file."""
    stored = json.loads((corpus_dir / "CORPUS-LOCK.json").read_text()).get("files", {})
    current = compute_lock(corpus_dir)["files"]
    out = [f"added:    {r}" for r in current if r not in stored]
    out += [f"modified: {r}" for r in current if r in stored and stored[r] != current[r]]
    out += [f"removed:  {r}" for r in stored if r not in current]
    return out


def main(argv: list[str]) -> int:
    current = compute_lock()
    server = (current["provenance"] or {}).get("serverVersion", "?")
    if "--check" in argv:
        try:
            lines = drift()
        except (OSError, ValueError):
            print("CORPUS-LOCK.json missing or unreadable. Run: python scripts/corpus_lock.py", file=sys.stderr)
            return 1
        if lines:
            print("Conformance corpus drifted from CORPUS-LOCK.json:", file=sys.stderr)
            for line in lines:
                print(f"  {line}", file=sys.stderr)
            print(
                "If this is a deliberate regeneration from the Server, rewrite the lock: "
                "python scripts/corpus_lock.py. Hand-edits to fixtures are never correct.",
                file=sys.stderr,
            )
            return 1
        print(f"corpus lock ok: {len(current['files'])} files, Server {server}")
        return 0
    LOCK_PATH.write_text(json.dumps(current, indent=2) + "\n")
    print(f"wrote testdata/conformance/CORPUS-LOCK.json: {len(current['files'])} files, Server {server}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
