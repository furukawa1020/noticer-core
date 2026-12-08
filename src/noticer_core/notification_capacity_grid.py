"""Exact 49-case grid of nonempty three-slot opportunity sets."""

from itertools import combinations, product
from typing import Any

from noticer_core.notification_capacity import Reservation
from noticer_core.notification_capacity_baseline import greedy
from noticer_core.notification_capacity_bound import bound, verify
from noticer_core.notification_capacity_match import matching


def comparison() -> dict[str, Any]:
    masks = tuple(group for n in (1, 2, 3) for group in combinations((3, 4, 5), n))
    rows = []
    for left, right in product(masks, repeat=2):
        job = (Reservation("primary", 5, left), Reservation("secondary", 5, right))
        assigned = matching(job)
        ceiling = bound(job)
        if not verify(job, assigned, ceiling):
            raise ValueError("reservation not certified")
        rows.append({
            "primary": left, "secondary": right, "optimum": len(assigned),
            "deadline_first": len(greedy(job)), "scarce_first": len(greedy(job, scarcity=True)),
        })
    return {
        "total": len(rows), "certified_complete": sum(r["optimum"] == 2 for r in rows),
        "deadline_first_matches": sum(r["optimum"] == r["deadline_first"] for r in rows),
        "scarce_first_matches": sum(r["optimum"] == r["scarce_first"] for r in rows),
        "rows": rows,
    }
