from noticer_core.receipt_multi_fixture import VISIBLE, incidence_game
from noticer_core.receipt_multi_solve import solve_multi


def test_common_availability_supports_full_delivery():
    result = solve_multi(incidence_game(3, (3, 5, 7)), VISIBLE)
    assert result.certificate is not None and result.certificate.value == 1
