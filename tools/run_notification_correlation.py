"""Write the HTTP correlation calibration for independent inspection."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from noticer_core.notification_correlation_control import correlation_control


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="noticer-correlation-") as directory:
        result = correlation_control(Path(directory))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
