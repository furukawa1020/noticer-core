"""Compare the same public contract with foresight and with no observer."""

from fractions import Fraction

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_limit_solve import solve_receipts
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.receipt_online_pairs import MAX_PAIRS, causal_pairs


def offline_value(game: OnlineGame, observer: Observer) -> Fraction:
    """K25 relaxation admits private future eligibility before deciding."""
    result = solve_receipts(game.instance, observer, Fraction())
    if result.certificate is None:
        raise RuntimeError("offline comparison incomplete")
    return result.certificate.value


def unrestricted_value(game: OnlineGame) -> Fraction:
    """Causal deadline optimum without any observer constraint."""
    completion = len(game.instance.worlds[0].actions)
    states = {
        (len(left) == completion, len(right) == completion)
        for left, right in causal_pairs(game, limit=MAX_PAIRS)
    }
    if (True, True) in states:
        return Fraction(1)
    if {(True, False), (False, True)} <= states:
        return Fraction(1, 2)
    return Fraction()
