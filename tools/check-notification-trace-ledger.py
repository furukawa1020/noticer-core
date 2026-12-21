"""Independently reconcile a trace ledger with its verified public capsule."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
from itertools import zip_longest
import json
from pathlib import Path


CHECKER = Path(__file__).with_name("check-notification-capsule.py")
SPEC = spec_from_file_location("capsule_checker", CHECKER)
CAPSULE = module_from_spec(SPEC)
SPEC.loader.exec_module(CAPSULE)

FIELDS = ("case", "first_slot", "different", "early_missing", "late_missing")


def observe(key: str, record: dict) -> tuple[str, str, str, str, str]:
    """Derive the earliest mismatch and missing lanes by a separate route."""
    early, late = record["worlds"]
    different = []
    slots = []
    for a, b in zip(early, late, strict=True):
        first = next(((x, y) for x, y in zip_longest(a["events"], b["events"]) if x != y), None)
        if first is not None:
            different.append(a["receiver"])
            slots.append(min(event[0] for event in first if event is not None))
    return (
        key, str(min(slots)) if slots else "-", ",".join(different) or "-",
        ",".join(row["receiver"] for row in early if row["delivered"] is None) or "-",
        ",".join(row["receiver"] for row in late if row["delivered"] is None) or "-",
    )


def reconcile(root: Path) -> dict:
    """Require byte-for-byte agreement with independent recomputation."""
    pack = (root / "notification-capsule" / "capsule.json").read_bytes()
    members = CAPSULE.unpack(pack)
    CAPSULE.check_paired(members, CAPSULE.read_cases(members))
    rows = [
        observe(key, CAPSULE.decode(members["observation/" + key]))
        for key in ("/".join(case) for case in CAPSULE.CASES)
    ]
    tsv = ("\n".join("\t".join(row) for row in (FIELDS, *rows)) + "\n").encode()
    path = root / "notification-trace-ledger"
    if (path / "ledger.tsv").read_bytes() != tsv:
        raise ValueError("TSV disagrees with replay")
    expected = {
        "schema": "notification-trace-ledger.v1", "synthetic": True,
        "source_capsule_sha256": CAPSULE.digest(pack), "ledger_sha256": CAPSULE.digest(tsv),
        "rows": len(rows), "observations_equal": sum(row[1] == "-" for row in rows),
        "both_complete": sum(row[3] == "-" and row[4] == "-" for row in rows),
        "equal_with_missing": sum(row[1] == "-" and (row[3] != "-" or row[4] != "-") for row in rows),
    }
    manifest = CAPSULE.decode((path / "manifest.json").read_bytes())
    if (manifest != expected or manifest["synthetic"] is not True
            or any(type(manifest[key]) is not int
                   for key in ("rows", "observations_equal", "both_complete", "equal_with_missing"))):
        raise ValueError("Manifest disagrees with replay")
    return expected


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(reconcile(args.dist), sort_keys=True))
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as error:
        print(json.dumps({"status": "invalid", "reason": str(error)}, sort_keys=True))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
