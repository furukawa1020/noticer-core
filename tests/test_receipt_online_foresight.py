from fractions import Fraction

from noticer_core.receipt_limit_solve import solve_receipts
from noticer_core.receipt_online_fixtures import SINGLE, unseen_future
from noticer_core.receipt_online_solve import solve_online


def test_offline_exact_private_plan_overestimates_causal_success():
    game = unseen_future()
    online = solve_online(game, SINGLE)
    offline = solve_receipts(game.instance, SINGLE, Fraction())
    assert offline.certificate is not None and offline.certificate.value == 1
    assert online.certificate is not None and online.certificate.value == Fraction(1, 2)
