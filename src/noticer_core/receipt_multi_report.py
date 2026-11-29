"""Public comparison report, including proper-subset gaps and negative controls."""

from typing import Any

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_fixture import JOINT, VISIBLE, incidence_game, missing_one
from noticer_core.receipt_multi_grid import compare_grid
from noticer_core.receipt_multi_solve import solve_multi
from noticer_core.receipt_multi_subsets import subset_values
from noticer_core.receipt_multi_support_gap import support_gap


def build_report() -> dict[str, Any]:
    """Report every declared instance without timing or private inputs."""
    hierarchy = {}
    for name, family in (("shared_support", missing_one), ("missing_support", support_gap)):
        hierarchy[name] = {}
        for count in (3, 4, 5):
            game = family(count)
            worst_proper = min(subset_values(game, VISIBLE, count - 1).values())
            result = solve_multi(game, VISIBLE)
            if result.certificate is None:
                raise RuntimeError("incomplete hierarchy instance")
            hierarchy[name][str(count)] = {
                "full": str(result.certificate.value), "all_proper": str(worst_proper)
            }
    game = missing_one()
    values = {}
    for key, view in (
        ("none", Observer(frozenset())), ("visible", VISIBLE), ("joint", JOINT),
        ("report_failure", Observer(VISIBLE.receivers, True)),
    ):
        result = solve_multi(game, view)
        if result.certificate is None:
            raise RuntimeError("incomplete observer comparison")
        values[key] = str(result.certificate.value)
    impossible = solve_multi(incidence_game(3, (0, 6, 7)), VISIBLE)
    if impossible.certificate is None:
        raise RuntimeError("incomplete unreachable control")
    return {
        "schema": "synthetic-multihistory-report.v1", "empirical": False,
        "hierarchy": hierarchy, "observer": values, "grid": compare_grid(),
        "controls": {
            "cutoff": solve_multi(game, VISIBLE, check_work=1).status,
            "invalid": solve_multi(game, VISIBLE, pivots=0).status,
            "unreachable": str(impossible.certificate.value),
        },
    }
