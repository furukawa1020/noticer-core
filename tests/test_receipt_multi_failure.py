from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_fixture import VISIBLE, missing_one
from noticer_core.receipt_multi_solve import solve_multi


def test_visible_global_failure_eliminates_success_from_partial_match():
    result = solve_multi(missing_one(), Observer(VISIBLE.receivers, True))
    assert result.certificate is not None and result.certificate.value == 0
