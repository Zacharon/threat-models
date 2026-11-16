"""Build data/attack/enterprise-techniques.json from a MITRE ATT&CK STIX bundle.

    python tools/build_attack_snapshot.py path/to/enterprise-attack-20.1.json

The bundle is about 55 MB and is not committed. This script keeps what the
validator needs: every Enterprise technique and sub-technique id with its
name, tactics and whether it is revoked or deprecated. It also records the
ATT&CK version, the download URL and the SHA-256 of the bundle it read, so
the snapshot can be rebuilt and compared.

Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OUTPUT = REPO_ROOT / "data" / "attack" / "enterprise-techniques.json"
SOURCE_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-{version}.json"


def build(bundle_path: Path, retrieved: str) -> dict:
    raw = bundle_path.read_bytes()
    bundle = json.loads(raw)
    objects = bundle["objects"]
    collection = next(o for o in objects if o["type"] == "x-mitre-collection")
    version = collection["x_mitre_version"]
    techniques = {}
    for item in objects:
        if item["type"] != "attack-pattern":
            continue
        external = next(
            (ref for ref in item.get("external_references", []) if ref.get("source_name") == "mitre-attack"),
            None,
        )
        if external is None:
            continue
        tactics = sorted(
            phase["phase_name"]
            for phase in item.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack"
        )
        techniques[external["external_id"]] = {
            "name": item["name"],
            "tactics": tactics,
            "retired": bool(item.get("revoked") or item.get("x_mitre_deprecated")),
        }
    return {
        "matrix": "Enterprise ATT&CK",
        "version": version,
        "source_url": SOURCE_URL.format(version=version),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "retrieved": retrieved,
        "technique_count": len(techniques),
        "techniques": dict(sorted(techniques.items())),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the committed ATT&CK technique snapshot.")
    parser.add_argument("bundle", help="path to an enterprise-attack-<version>.json STIX bundle")
    parser.add_argument("--retrieved", required=True, help="date the bundle was downloaded, YYYY-MM-DD")
    args = parser.parse_args(argv)
    snapshot = build(Path(args.bundle), args.retrieved)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(snapshot, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT.relative_to(REPO_ROOT).as_posix()}: ATT&CK {snapshot['version']}, {snapshot['technique_count']} techniques")
    return 0


if __name__ == "__main__":
    sys.exit(main())
