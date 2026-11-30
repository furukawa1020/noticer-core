"""Complete readiness grid for three slots, a visible action and two hidden ones."""

from itertools import combinations_with_replacement, product

from noticer_core.receipt_limit_contract import ReceiptProblem
from noticer_core.receipt_online_baseline import offline_value, unrestricted_value
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.receipt_online_fixtures import SINGLE
from noticer_core.receipt_online_solve import solve_online
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def compare_grid() -> dict[str, int]:
    """Keep all 136 unordered history pairs and every non-result."""
    hidden_slots = ((0,), (0, 1), (0, 2), (0, 1, 2))
    tapes = tuple(SharedSlotCase(
        (1, 1, 1),
        (SharedAction("a", 2, (1, 2)), SharedAction("b", 2, b), SharedAction("c", 2, c)),
    ) for b, c in product(hidden_slots, repeat=2))
    totals = dict(
        cases=0, verified=0, incomplete=0, law_gain_over_seedwise=0, law_ties_seedwise=0,
        offline_overestimates=0, online_privacy_cost=0,
    )
    for left, right in combinations_with_replacement(tapes, 2):
        game = OnlineGame(ReceiptProblem(
            (left, right), (("a", "visible"), ("b", "shadow"), ("c", "shadow"))
        ))
        totals["cases"] += 1
        law = solve_online(game, SINGLE)
        seed = solve_online(game, SINGLE, seedwise=True)
        if law.certificate is None or seed.certificate is None:
            if law.status in ("invalid", "rejected") or seed.status in ("invalid", "rejected"):
                raise RuntimeError("a grid solver proposed an invalid proof")
            totals["incomplete"] += 1
            continue
        totals["verified"] += 1
        value, paired = law.certificate.value, seed.certificate.value
        offline, free = offline_value(game, SINGLE), unrestricted_value(game)
        if not paired <= value <= min(offline, free):
            raise RuntimeError("constraint relaxation cannot reduce utility")
        totals["law_gain_over_seedwise"] += value > paired
        totals["law_ties_seedwise"] += value == paired
        totals["offline_overestimates"] += offline > value
        totals["online_privacy_cost"] += free > value
    return totals
