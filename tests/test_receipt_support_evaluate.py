from fractions import Fraction

from noticer_core.receipt_support_cases import fixture
from noticer_core.receipt_support_evaluate import optimum


def test_three_distinct_types_are_not_enough_for_a_four_type_upper():
    game = fixture("eight-3", "visible")
    assert optimum(game, (0, 1, 2))[0] == 1
    assert optimum(game, (0, 1, 2, 7))[0] == Fraction(3, 4)


def test_same_type_duplicates_and_singleton_are_not_joint_obstructions():
    game = fixture("eight-3", "joint", True)
    assert optimum(game, (0,))[0] == 1
    assert optimum(game, (0, 4))[0] == 1
    assert optimum(game, (0, 5))[0] == 0
