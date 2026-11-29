"""Record the fixed synthetic multihistory comparison as JSON."""

import argparse
import json
from pathlib import Path

from noticer_core.receipt_multi_report import build_report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    output = parser.parse_args().output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes((json.dumps(build_report(), indent=2, sort_keys=True) + "\n").encode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
