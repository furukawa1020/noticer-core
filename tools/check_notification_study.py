"""Reconcile a bounded synthetic report without starting a service."""

import argparse
from pathlib import Path

from noticer_core.notification_metrics import SCHEMA, summarize
from noticer_core.slot_mix_json import MAX_BUNDLE_BYTES, decode_json, exact_members


def check(raw: bytes) -> bool:
    data = exact_members(decode_json(raw), {
        "schema", "synthetic_inputs", "observation_unit", "records", "summary",
    })
    return (
        data["schema"] == SCHEMA and data["synthetic_inputs"] is True
        and data["observation_unit"] == "logical-slot"
        and summarize(data["records"]) == data["summary"]
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    try:
        with args.file.open("rb") as stream:
            ok = check(stream.read(MAX_BUNDLE_BYTES + 1))
    except (ValueError, TypeError, AttributeError, OSError):
        ok = False
    print("consistent" if ok else "rejected")
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
