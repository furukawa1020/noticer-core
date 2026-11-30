"""Write the exact synthetic causal comparison as JSON."""

import argparse
import json
from pathlib import Path

from noticer_core.receipt_online_report import build_report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    target = parser.parse_args().output
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes((json.dumps(build_report(), sort_keys=True, indent=2) + "\n").encode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
