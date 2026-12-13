"""Compare public reservation methods and execute the key case over local HTTP."""

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory

from noticer_core.notification_capacity import Reservation
from noticer_core.notification_capacity_baseline import greedy
from noticer_core.notification_capacity_bound import bound, verify
from noticer_core.notification_capacity_grid import comparison
from noticer_core.notification_capacity_match import matching
from noticer_core.notification_capacity_run import run_reserved


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    jobs = (Reservation("primary", 4, (3, 4)), Reservation("secondary", 4, (3,)))
    proof = bound(jobs)
    ordered = {
        "deadline_first": greedy(jobs),
        "scarce_first": greedy(jobs, scarcity=True),
        "matching": matching(jobs),
    }
    if not verify(jobs, ordered["matching"], proof):
        raise RuntimeError("no matching capacity certificate")
    with TemporaryDirectory(prefix="noticer-capacity-") as scratch:
        runtime = {
            key: [asdict(lane) for lane in run_reserved(jobs, value, Path(scratch) / key)]
            for key, value in ordered.items()
        }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "schema": "local-notification-reservation.v1", "synthetic_inputs": True,
        "grid": comparison(), "example": {"jobs": [asdict(job) for job in jobs], "lanes": runtime},
    }
    args.output.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n",
                           encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
