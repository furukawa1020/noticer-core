"""Compare with the two-history causal checker and the offline relaxation."""

from fractions import Fraction
from itertools import combinations

from noticer_core.receipt_limit_contract import ReceiptProblem
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_solve import solve_multi
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.receipt_online_solve import solve_online
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.receipt_tri_solve import solve


def pair_limits(game: TripleGame, observer: Observer) -> tuple[Fraction, ...]:
    """Give each pair its strongest causal protocol, not a reused seed mapping."""
    output = []
    for left, right in combinations(game.problem.worlds, 2):
        case = OnlineGame(ReceiptProblem((left, right), game.problem.recipients))
        attempt = solve_online(case, observer)
        if attempt.certificate is None:
            raise ValueError("unverified pair benchmark")
        output.append(attempt.certificate.value)
    return tuple(output)


def relaxations(game: TripleGame, observer: Observer) -> tuple[Fraction, Fraction]:
    """Full-foresight privacy, and causal utility without an observer."""
    offline = solve_multi(game.problem, observer)
    free = solve(game, Observer(frozenset()))
    if offline.certificate is None or free.proof is None:
        raise ValueError("unverified relaxation")
    return offline.certificate.value, free.proof.value
