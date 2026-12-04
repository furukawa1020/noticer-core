"""Check synthetic history-extension evidence without solving an LP."""

import argparse
import hashlib
import json
from pathlib import Path

from noticer_core.receipt_limit_enumerate import MAX_STEPS, ReceiptCutoff
from noticer_core.receipt_sparse_bundle import parse_extension
from noticer_core.receipt_sparse_fixture import eight_histories
from noticer_core.receipt_sparse_lift import verify_lift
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
        reveal, proof = parse_extension(raw)
        if not verify_lift(eight_histories(reveal), proof, args.max_work):
            code, report = 2, {"status": "rejected"}
        else:
            code, report = 0, {
                "status": "verified", "value": str(proof.upper.value), "reveal": reveal,
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
    except ReceiptCutoff:
        code, report = 3, {"status": "inconclusive"}
    except (OSError, ValueError, TypeError):
        code, report = 2, {"status": "invalid"}
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
