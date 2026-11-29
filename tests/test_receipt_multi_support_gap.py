import pytest

from noticer_core.receipt_multi_fixture import VISIBLE
from noticer_core.receipt_multi_solve import solve_multi
from noticer_core.receipt_multi_subsets import subset_values
from noticer_core.receipt_multi_support_gap import support_gap


@pytest.mark.parametrize("n", (3, 4, 5))
def test_all_maximal_proper_subsets_pass_while_full_class_has_zero(n):
    game = support_gap(n)
    assert set(subset_values(game, VISIBLE, n - 1).values()) == {1}
    result = solve_multi(game, VISIBLE)
    assert result.certificate is not None and result.certificate.value == 0
