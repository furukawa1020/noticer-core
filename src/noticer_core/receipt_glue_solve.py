"""Certify the exact local-plan result and preserve distinct non-results."""

from dataclasses import dataclass
from fractions import Fraction
from typing import Literal

from noticer_core.receipt_glue_catalog import catalog
from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_dual import GlueProof, extract
from noticer_core.receipt_glue_lp import program_for
from noticer_core.receipt_glue_primal import local_laws
from noticer_core.receipt_glue_replay import attained
from noticer_core.receipt_glue_tree import prefix_tree
from noticer_core.receipt_glue_upper import upper_bound
from noticer_core.receipt_limit_enumerate import MAX_STEPS, ReceiptCutoff
from noticer_core.receipt_tri_simplex import MAX_PIVOTS, optimize


@dataclass(frozen=True)
class GlueResult:
    status: Literal["verified", "invalid", "inconclusive", "rejected"]
    proof: GlueProof | None = None


def verify(game: GlueGame, proof: GlueProof, budget: int = MAX_STEPS) -> bool:
    """Recheck exact lower and upper without using the LP or representatives."""
    if type(proof.value) is not Fraction or not 0 <= proof.value <= 1:
        return False
    try:
        return attained(game, proof.laws) == proof.value == upper_bound(game, proof, budget)
    except (ValueError, TypeError):
        return False


def solve(
    game: GlueGame, *, work: int = MAX_STEPS, check: int = MAX_STEPS,
    pivots: int = MAX_PIVOTS
) -> GlueResult:
    """Do not emit a certificate if any stage halted early."""
    try:
        if type(check) is not int or not 0 < check <= MAX_STEPS:
            raise ValueError("invalid checker bound")
        links = prefix_tree(game)
        choices = catalog(game, links, work)
        program, labels = program_for(choices, links)
        answer = optimize(program, pivots)
        proof = extract(local_laws(choices, answer), labels, answer)
        if not verify(game, proof, check):
            return GlueResult("rejected")
    except ReceiptCutoff:
        return GlueResult("inconclusive")
    except ValueError:
        return GlueResult("invalid")
    return GlueResult("verified", proof)
