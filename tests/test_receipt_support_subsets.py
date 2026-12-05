import pytest

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_support_subsets import antichain, universe


def test_audit_boundary_is_exact_and_does_not_return_a_partial_universe():
    assert len(universe(8)) == 255
    assert universe(1, 1) == ((0,),)
    with pytest.raises(ReceiptCutoff):
        universe(8, 254)
    with pytest.raises(ValueError):
        universe(8, 256)


@pytest.mark.parametrize("rows", [((1,), (0,)), ((0,), (0,)), ((0,), (0, 1))])
def test_antichain_rejects_order_aliases_and_redundancy(rows):
    with pytest.raises(ValueError):
        antichain(4, rows)
