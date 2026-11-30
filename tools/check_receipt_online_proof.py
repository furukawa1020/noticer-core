"""Verify a standalone causal circulation proof without running synthesis."""

import argparse
import hashlib
import json
from pathlib import Path

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_online_bundle import parse_proof
from noticer_core.receipt_online_pairs import MAX_PAIRS
from noticer_core.receipt_online_solve import verify_certificate
from noticer_core.slot_mix_json import MAX_BUNDLE_BYTES


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--max-work", type=int, default=MAX_PAIRS)
    args = parser.parse_args()
    try:
        with args.artifact.open("rb") as stream:
            payload = stream.read(MAX_BUNDLE_BYTES + 1)
        proof = parse_proof(payload)
        if verify_certificate(*proof, budget=args.max_work):
            code, result = 0, {
                "status": "verified", "value": str(proof[2].value),
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        else:
            code, result = 2, {"status": "rejected"}
    except ReceiptCutoff:
        code, result = 3, {"status": "inconclusive"}
    except (ValueError, OSError):
        code, result = 2, {"status": "invalid"}
    print(json.dumps(result, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
