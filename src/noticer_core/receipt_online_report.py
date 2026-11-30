"""Deterministic synthetic comparison and bounded non-results."""

from typing import Any

from noticer_core.receipt_online_baseline import offline_value, unrestricted_value
from noticer_core.receipt_online_fixtures import JOINT, SINGLE, swapped_traces, unseen_future
from noticer_core.receipt_online_grid import compare_grid
from noticer_core.receipt_online_solve import solve_online


def build_report() -> dict[str, Any]:
    """Record scopes, both useful examples, and explicit unmatched controls."""
    series = {}
    for label, maker in (("foresight", unseen_future), ("trace_swap", swapped_traces)):
        game = maker()
        items = {
            "distribution": solve_online(game, SINGLE),
            "seedwise": solve_online(game, SINGLE, seedwise=True),
            "joint": solve_online(game, JOINT),
        }
        values = {}
        for name, result in items.items():
            if result.certificate is None:
                raise RuntimeError("incomplete required fixture")
            values[name] = str(result.certificate.value)
        series[label] = {
            **values, "offline": str(offline_value(game, SINGLE)),
            "unrestricted": str(unrestricted_value(game)),
        }
    control = swapped_traces()
    return {
        "schema": "synthetic-causal-receipt-study.v1", "empirical": False, "examples": series,
        "grid": compare_grid(),
        "controls": {
            "candidate_cutoff": solve_online(control, SINGLE, pairs=1).status,
            "cycle_cutoff": solve_online(control, SINGLE, cycles=1).status,
            "checker_cutoff": solve_online(control, SINGLE, check=1).status,
            "invalid": solve_online(control, SINGLE, pairs=0).status,
        },
    }
