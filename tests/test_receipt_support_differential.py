import pytest

from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_limit_enumerate import enumerate_schedules
from noticer_core.receipt_multi_projection import project_plan
from noticer_core.receipt_support_cases import fixture
from noticer_core.receipt_support_evaluate import optimum
from noticer_core.receipt_support_restrict import restrict
from noticer_core.receipt_support_subsets import universe


@pytest.mark.parametrize("view", ["visible", "joint"])
def test_small_nonsingletons_match_when_the_general_solver_finishes(view):
    game = fixture("three", view)
    outcomes = []
    for indices in universe(3):
        if len(indices) > 1:
            subset = restrict(game, indices)
            full = solve(subset)
            outcomes.append(full.status)
            expected = optimum(game, indices)[0]
            if full.proof is not None:
                assert full.status == "verified" and full.proof.value == expected
            if view == "joint":
                assert expected == 0
                receipts = []
                assert set(dict(subset.problem.recipients).values()) == subset.observer.receivers
                for i, world in enumerate(subset.problem.worlds):
                    outcomes_i = (
                        project_plan(subset.problem, subset.observer, i, plan)
                        for plan in enumerate_schedules(world)
                    )
                    receipts.append({trace for trace, complete in outcomes_i if complete})
                assert all(receipts) and not set.intersection(*receipts)
    assert outcomes == ["verified"] * 3 + ["verified" if view == "visible" else "inconclusive"]
