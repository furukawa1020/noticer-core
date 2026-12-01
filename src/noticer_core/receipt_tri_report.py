"""Report certified numbers and keep unverified observations explicit."""

from typing import Any

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_tri_baselines import pair_limits, relaxations
from noticer_core.receipt_tri_fixtures import JOINT, VISIBLE, ternary_gap
from noticer_core.receipt_tri_grid import compare_grid
from noticer_core.receipt_tri_solve import solve


def build_report(*, include_grid: bool = False) -> dict[str, Any]:
    """Record deterministic comparison data and declared work controls."""
    game = ternary_gap()
    modes = {}
    for name, view, seedwise in (
        ("causal_distribution", VISIBLE, False),
        ("seedwise", VISIBLE, True),
        ("failure_visible", Observer(VISIBLE.receivers, True), False),
        ("coalition", JOINT, False),
    ):
        outcome = solve(game, view, seedwise=seedwise)
        modes[name] = {
            "status": outcome.status,
            "value": None if outcome.proof is None else str(outcome.proof.value),
        }
    offline, unrestricted = relaxations(game, VISIBLE)
    data: dict[str, Any] = {
        "schema": "synthetic-ternary-causal-receipts.v1", "empirical": False,
        "fixture": {
            "pairs": list(map(str, pair_limits(game, VISIBLE))),
            "offline": str(offline), "unrestricted": str(unrestricted), "modes": modes,
        },
        "controls": {
            "scan_cutoff": solve(game, VISIBLE, check=1).status,
            "search_cutoff": solve(game, VISIBLE, work=1).status,
            "pivot_cutoff": solve(game, VISIBLE, pivots=1).status,
            "invalid": solve(game, VISIBLE, work=0).status,
        },
    }
    if include_grid:
        data["grid"] = compare_grid()
    return data
