"""An intentional, synthetic calibration of marginal versus joint observations."""

from pathlib import Path
from typing import Any

from noticer_core.notification_capacity import Reservation
from noticer_core.notification_capacity_run import run_reserved
from noticer_core.notification_distribution import tv

JOBS = (Reservation("primary", 2, (1, 2)), Reservation("secondary", 5, (4, 5)))


def correlation_control(directory: Path) -> dict[str, Any]:
    """Observe two equal-weight branches per world over the actual local service."""
    worlds = []
    for world in (0, 1):
        branches = []
        for coin in (0, 1):
            assigned = (("primary", 1 + coin), ("secondary", 4 + (coin ^ world)))
            received = run_reserved(JOBS, assigned, directory / f"{world}-{coin}")
            if any(lane.delivered is None for lane in received):
                raise RuntimeError("synthetic calibration failed to deliver")
            branches.append(tuple(lane.events for lane in received))
        worlds.append(branches)
    left, right = worlds
    return {
        "role": "deliberately-constructed-control",
        "primary_tv": str(tv([row[0] for row in left], [row[0] for row in right])),
        "secondary_tv": str(tv([row[1] for row in left], [row[1] for row in right])),
        "joint_tv": str(tv(left, right)),
        "branches": worlds,
    }
