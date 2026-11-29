from noticer_core.receipt_multi_fixture import VISIBLE, incidence_game
from noticer_core.receipt_multi_solve import solve_multi


def test_infeasible_history_has_zero_even_if_other_histories_can_succeed():
    result = solve_multi(incidence_game(3, (0, 6, 7)), VISIBLE)
    assert result.certificate is not None and result.certificate.value == 0
    assert result.certificate.world_weights == (1, 0, 0)
