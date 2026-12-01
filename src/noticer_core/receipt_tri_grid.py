"""Keep all unordered distinct triples in a fixed small readiness universe."""

from itertools import combinations, product

from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_tri_baselines import pair_limits
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.receipt_tri_fixtures import READY_SETS, RECIPIENTS, VISIBLE, tape
from noticer_core.receipt_tri_solve import solve


def compare_grid() -> dict[str, int]:
    """Nine tapes: both hidden actions have at least one future slot."""
    tapes = tuple(tape(a, b) for a, b in product(READY_SETS[1:], repeat=2))
    counts = dict(
        cases=0, verified=0, incomplete=0, pair_overestimates=0, pair_ties=0,
        all_pairs_one_but_full_lower=0, law_gain_over_seedwise=0, law_ties_seedwise=0,
    )
    for histories in combinations(tapes, 3):
        game = TripleGame(MultiProblem(histories, RECIPIENTS))
        counts["cases"] += 1
        full = solve(game, VISIBLE)
        strong = solve(game, VISIBLE, seedwise=True)
        if full.proof is None or strong.proof is None:
            if "inconclusive" not in (full.status, strong.status) or (
                full.status in ("invalid", "rejected") or strong.status in ("invalid", "rejected")
            ):
                raise RuntimeError("grid produced an uncertified conclusion")
            counts["incomplete"] += 1
            continue
        pairs = min(pair_limits(game, VISIBLE))
        value = full.proof.value
        if not strong.proof.value <= value <= pairs:
            raise RuntimeError("relaxation ordering violation")
        counts["verified"] += 1
        counts["pair_overestimates" if pairs > value else "pair_ties"] += 1
        counts["law_gain_over_seedwise" if value > strong.proof.value else "law_ties_seedwise"] += 1
        counts["all_pairs_one_but_full_lower"] += pairs == 1 and value != 1
    return counts
