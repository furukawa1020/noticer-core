from fractions import Fraction

from noticer_core.receipt_multi_catalog import TraceChoice
from noticer_core.receipt_multi_construct import from_catalog


def test_three_world_upper_and_lower_use_equal_weights_on_triangle():
    catalog = tuple(TraceChoice((), mask, ((), (), ())) for mask in (3, 5, 6))
    result = from_catalog(catalog, 3, 100)
    assert result.value == Fraction(2, 3)
    assert result.world_weights == (Fraction(1, 3),) * 3
