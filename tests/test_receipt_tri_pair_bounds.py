from noticer_core.receipt_tri_baselines import pair_limits
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap


def test_each_causal_pair_achieves_full_delivery_with_common_receipts():
    assert pair_limits(ternary_gap(), VISIBLE) == (1, 1, 1)
