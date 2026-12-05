"""Generate a tight core certificate and maximal strictly weaker witnesses."""

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_support_evaluate import optimum
from noticer_core.receipt_support_evidence import OmissionWitness, SupportEvidence
from noticer_core.receipt_support_frontier import frontier
from noticer_core.receipt_support_subsets import MAX_SUBSETS


def construct(game: GlueGame, budget: int = MAX_SUBSETS) -> SupportEvidence:
    cores, weaker = frontier(game, budget)
    value, laws = optimum(game, tuple(range(len(game.problem.worlds))))
    witnesses = tuple(OmissionWitness(row, optimum(game, row)[1]) for row in weaker)
    return SupportEvidence(value, laws, cores, witnesses)
