"""Compare all fixed triples, including ties and non-results."""

from itertools import combinations, product

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.receipt_tri_fixtures import READY_SETS, RECIPIENTS, VISIBLE, tape
from noticer_core.receipt_tri_solve import solve as tuple_solve


def compare_grid() -> dict[str, int]:
    """Reuse the K28 readiness universe without removing hard triples."""
    cases = tuple(tape(a, b) for a, b in product(READY_SETS[1:], repeat=2))
    result = dict(cases=0, exact_agreements=0, disagreements=0, inconclusive=0)
    for histories in combinations(cases, 3):
        problem = MultiProblem(histories, RECIPIENTS)
        local = solve(GlueGame(problem, VISIBLE))
        direct = tuple_solve(TripleGame(problem), VISIBLE)
        result["cases"] += 1
        if local.proof is None or direct.proof is None:
            if "inconclusive" not in (local.status, direct.status) or any(
                status in ("invalid", "rejected") for status in (local.status, direct.status)
            ):
                raise RuntimeError("grid hit a rejected or invalid case")
            result["inconclusive"] += 1
        elif local.proof.value == direct.proof.value:
            result["exact_agreements"] += 1
        else:
            result["disagreements"] += 1
    return result
