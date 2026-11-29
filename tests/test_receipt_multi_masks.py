from noticer_core.receipt_multi_catalog import TraceChoice
from noticer_core.receipt_multi_masks import frontier


def test_dominated_success_mask_cannot_improve_nonnegative_utility():
    a, b, c = (TraceChoice((), mask, ((), (), ())) for mask in (1, 3, 6))
    assert frontier((a, b, c)) == (b, c)
