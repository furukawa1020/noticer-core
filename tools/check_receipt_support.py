"""Verify an exact minimal-support artifact without synthesizing a policy."""

import argparse
import hashlib
import json
from pathlib import Path

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_support_bundle import load_support
from noticer_core.receipt_support_cases import fixture
from noticer_core.receipt_support_subsets import MAX_SUBSETS
from noticer_core.receipt_support_verify import verify_support
from noticer_core.slot_mix_json import MAX_BUNDLE_BYTES


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--max-subsets", type=int, default=MAX_SUBSETS)
    args = parser.parse_args()
    try:
        if not 1 <= args.max_subsets <= MAX_SUBSETS:
            raise ValueError("invalid subset budget")
        with args.file.open("rb") as stream:
            raw = stream.read(MAX_BUNDLE_BYTES + 1)
        name, view, failure, proof = load_support(raw)
        if not verify_support(fixture(name, view, failure), proof, args.max_subsets):
            code, result = 2, {"status": "rejected"}
        else:
            code, result = 0, {
                "status": "verified", "fixture": name, "view": view, "failure": failure,
                "value": str(proof.value), "minimum_size": min(map(len, proof.cores)),
                "number_of_cores": len(proof.cores), "sha256": hashlib.sha256(raw).hexdigest(),
            }
    except ReceiptCutoff:
        code, result = 3, {"status": "inconclusive"}
    except (OSError, ValueError, TypeError):
        code, result = 2, {"status": "invalid"}
    print(json.dumps(result, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
