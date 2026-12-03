"""Check local-plan evidence without rebuilding the synthesis LP."""

import argparse
import hashlib
import json
from pathlib import Path

from noticer_core.receipt_glue_bundle import parse
from noticer_core.receipt_glue_solve import verify
from noticer_core.receipt_limit_enumerate import MAX_STEPS, ReceiptCutoff
from noticer_core.slot_mix_json import MAX_BUNDLE_BYTES


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--max-work", type=int, default=MAX_STEPS)
    args = parser.parse_args()
    try:
        if not 0 < args.max_work <= MAX_STEPS:
            raise ValueError("invalid verifier budget")
        with args.file.open("rb") as stream:
            raw = stream.read(MAX_BUNDLE_BYTES + 1)
        result = parse(raw)
        if verify(*result, budget=args.max_work):
            code, report = 0, {
                "status": "verified", "value": str(result[1].value),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        else:
            code, report = 2, {"status": "rejected"}
    except ReceiptCutoff:
        code, report = 3, {"status": "inconclusive"}
    except (ValueError, OSError):
        code, report = 2, {"status": "invalid"}
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
