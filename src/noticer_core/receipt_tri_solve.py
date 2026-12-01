"""Solve and independently certify the bounded ternary problem."""

from dataclasses import dataclass
from typing import Literal

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_observer import validate_view
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.receipt_tri_edges import edges_for, make_edge
from noticer_core.receipt_tri_enumerate import MAX_TUPLES
from noticer_core.receipt_tri_lp import make_program
from noticer_core.receipt_tri_replay import lower_value
from noticer_core.receipt_tri_simplex import MAX_PIVOTS, optimize
from noticer_core.receipt_tri_upper import verify_upper
from noticer_core.receipt_tri_witness import TripleProof, extract


@dataclass(frozen=True)
class TripleResult:
    status: Literal["verified", "invalid", "inconclusive", "rejected"]
    proof: TripleProof | None = None


def verify_proof(
    game: TripleGame, observer: Observer, proof: TripleProof, *,
    seedwise: bool = False, budget: int = MAX_TUPLES
) -> bool:
    """The optimization path is not called by either verifier."""
    validate_view(game.problem, observer)
    if type(seedwise) is not bool:
        return False
    try:
        lower = lower_value(game, observer, proof.law)
        if seedwise:
            for plans, mass in proof.law:
                if mass and len(set(make_edge(game, observer, plans).traces)) != 1:
                    return False
    except (ValueError, TypeError):
        return False
    return lower == proof.value and verify_upper(game, observer, proof, budget, seedwise=seedwise)


def solve(
    game: TripleGame, observer: Observer, *, seedwise: bool = False,
    work: int = MAX_TUPLES, check: int = MAX_TUPLES, pivots: int = MAX_PIVOTS
) -> TripleResult:
    """A budget cutoff in either path never carries a verified proof."""
    try:
        validate_view(game.problem, observer)
        if type(seedwise) is not bool:
            raise ValueError("invalid comparison mode")
        edges = edges_for(game, observer, work)
        if seedwise:
            edges = tuple(edge for edge in edges if len(set(edge.traces)) == 1)
        program = make_program(edges)
        proof = extract(edges, program, optimize(program, pivots))
        if not verify_proof(game, observer, proof, seedwise=seedwise, budget=check):
            return TripleResult("rejected")
    except ReceiptCutoff:
        return TripleResult("inconclusive")
    except ValueError:
        return TripleResult("invalid")
    return TripleResult("verified", proof)
