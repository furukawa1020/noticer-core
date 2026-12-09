"""Build or check a manifest for an existing synthetic evidence directory."""

import argparse
from pathlib import Path

from noticer_core.notification_release_verify import verify_release
from noticer_core.notification_release_write import publish


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verb", choices=("build", "check"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        if args.verb == "build":
            publish(args.directory)
        ok = verify_release(args.directory)
    except (TypeError, ValueError, OSError):
        print("invalid")
        return 2
    print("consistent" if ok else "mismatch")
    return 0 if ok else 3


if __name__ == "__main__":
    raise SystemExit(main())
