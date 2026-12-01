from noticer_core.receipt_tri_baselines import relaxations
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap


def test_neither_fixed_observation_nor_causality_alone_forces_the_gap():
    assert relaxations(ternary_gap(), VISIBLE) == (1, 1)
