from fractions import Fraction

from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap
from noticer_core.receipt_tri_solve import solve


def test_reference_history_choice_does_not_change_the_bound():
    case = ternary_gap()
    worlds = case.problem.worlds
    for ordering in ((2, 0, 1), (1, 2, 0)):
        reordered = TripleGame(MultiProblem(
            tuple(worlds[i] for i in ordering), case.problem.recipients,
        ))
        value = solve(reordered, VISIBLE).proof
        assert value is not None and value.value == Fraction(3, 4)
