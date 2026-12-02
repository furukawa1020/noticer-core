from fractions import Fraction
from itertools import combinations

import pytest

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_family import same_receipt
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_replay import replay_law


@pytest.mark.parametrize("n", (3, 4))
def test_same_observed_receipt_family_fails_to_compose(n):
    game = same_receipt(n)
    result = solve(game)
    assert result.proof is not None and result.proof.value == Fraction(n - 1, n)
    for tapes in combinations(game.problem.worlds, n - 1):
        reduced = GlueGame(MultiProblem(tapes, game.problem.recipients), game.observer)
        witness = solve(reduced).proof
        assert witness is not None and witness.value == 1
        assert replay_law(reduced.problem, reduced.observer, 0, witness.laws[0])[0] == {
            ((n, "visible", "a"),): 1
        }
