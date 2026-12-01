"""Recheck the serialized ternary witness without using the optimizer."""

import argparse
import hashlib
import json
from pathlib import Path

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_tri_bundle import parse
from noticer_core.receipt_tri_enumerate import MAX_TUPLES
from noticer_core.receipt_tri_solve import verify_proof
from noticer_core.slot_mix_json import MAX_BUNDLE_BYTES


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--max-work", type=int, default=MAX_TUPLES)
    args = parser.parse_args()
    try:
        with args.file.open("rb") as stream:
            raw = stream.read(MAX_BUNDLE_BYTES + 1)
        proof = parse(raw)
        if verify_proof(*proof, budget=args.max_work):
            code, output = 0, {
                "status": "verified", "value": str(proof[2].value),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        else:
            code, output = 2, {"status": "rejected"}
    except ReceiptCutoff:
        code, output = 3, {"status": "inconclusive"}
    except (ValueError, OSError):
        code, output = 2, {"status": "invalid"}
    print(json.dumps(output, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
