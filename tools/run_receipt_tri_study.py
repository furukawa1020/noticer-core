"""Write deterministic result and comparison artifacts."""

import argparse
import json
from pathlib import Path

from noticer_core.receipt_tri_report import build_report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--grid", action="store_true")
    args = parser.parse_args()
    args.file.parent.mkdir(parents=True, exist_ok=True)
    data = build_report(include_grid=args.grid)
    args.file.write_bytes((json.dumps(data, sort_keys=True, indent=2) + "\n").encode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
