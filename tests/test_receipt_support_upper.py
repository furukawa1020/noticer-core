from fractions import Fraction

from noticer_core.receipt_support_joint_upper import joint_upper
from noticer_core.receipt_support_upper import first_choice_upper


def test_upper_depends_on_type_coverage_not_raw_history_count():
    assert first_choice_upper(3, frozenset({0, 1, 2})) == Fraction(2, 3)
    assert first_choice_upper(4, frozenset({0, 1, 2})) == 1
    assert first_choice_upper(4, frozenset({0, 1, 2, 3})) == Fraction(3, 4)


def test_hidden_observation_changes_the_threshold():
    assert joint_upper(frozenset({2})) == 1
    assert joint_upper(frozenset({2, 3})) == 0
