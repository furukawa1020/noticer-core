"""Checked exact result for the two-history online receipt model."""

from dataclasses import dataclass
from fractions import Fraction
from typing import Literal

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_online_causality import PlanPair
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.receipt_online_cycle_values import cycle_frontier
from noticer_core.receipt_online_cycles import MAX_CYCLE_WORK
from noticer_core.receipt_online_graph import trace_graph
from noticer_core.receipt_online_optimize import optimal_cycle_law
from noticer_core.receipt_online_pairs import MAX_PAIRS
from noticer_core.receipt_online_potential import Potential, potentials
from noticer_core.receipt_online_replay import PairLaw, attained
from noticer_core.receipt_online_upper import verify_upper


@dataclass(frozen=True)
class OnlineCertificate:
    value: Fraction
    q: Fraction
    law: PairLaw
    witness: Potential
    seedwise: bool


@dataclass(frozen=True)
class OnlineResult:
    status: Literal["verified", "invalid", "inconclusive", "rejected"]
    certificate: OnlineCertificate | None = None


def verify_certificate(
    game: OnlineGame, observer: Observer, proof: OnlineCertificate, budget: int
) -> bool:
    """Verify both sides, without invoking either optimizer."""
    try:
        value = attained(game, observer, proof.law, seedwise=proof.seedwise)
    except (ValueError, TypeError):
        return False
    return value == proof.value and verify_upper(
        game, observer, proof.q, proof.value, proof.witness, seedwise=proof.seedwise,
        budget=budget
    )


def solve_online(
    game: OnlineGame, observer: Observer, *, seedwise: bool = False,
    pairs: int = MAX_PAIRS, cycles: int = MAX_CYCLE_WORK, check: int = MAX_PAIRS
) -> OnlineResult:
    """Only a validated bound/law pair is labeled verified."""
    if type(seedwise) is not bool:
        return OnlineResult("invalid")
    try:
        edges = trace_graph(game, observer, limit=pairs)
        if seedwise:
            edges = tuple(edge for edge in edges if edge.left == edge.right)
        value, q, mixing = optimal_cycle_law(cycle_frontier(edges, cycles))
        masses: dict[PlanPair, Fraction] = {}
        for cycle, mass in mixing:
            for edge in cycle:
                masses[edge.plans] = masses.get(edge.plans, Fraction()) + mass / len(cycle)
        witness = potentials(edges, q, value)
        proof = OnlineCertificate(value, q, tuple(sorted(masses.items())), witness, seedwise)
        checked = verify_certificate(game, observer, proof, check)
    except ReceiptCutoff:
        return OnlineResult("inconclusive")
    except ValueError:
        return OnlineResult("invalid")
    return OnlineResult("verified", proof) if checked else OnlineResult("rejected")
