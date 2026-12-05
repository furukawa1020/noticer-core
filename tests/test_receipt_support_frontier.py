from itertools import product

from noticer_core.receipt_support_cases import fixture
from noticer_core.receipt_support_frontier import frontier


def test_exactly_one_of_each_type_is_minimal_for_the_visible_recipient():
    game = fixture("eight-3", "visible")
    cores, weaker = frontier(game)
    expected = {tuple(sorted(r)) for r in product((0, 4), (1, 5), (2, 6), (3, 7))}
    assert set(cores) == expected
    assert len(cores) == 16
    assert len(weaker) == 4 and {len(row) for row in weaker} == {6}


def test_joint_minimal_cores_are_exactly_the_different_type_pairs():
    cores, weaker = frontier(fixture("eight-3", "joint"))
    assert len(cores) == 24
    assert all(len(pair) == 2 and pair[0] % 4 != pair[1] % 4 for pair in cores)
    assert weaker == ((0, 4), (1, 5), (2, 6), (3, 7))
