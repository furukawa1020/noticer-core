"""Reuse a certified upper bound under extension of the history set."""

from dataclasses import dataclass

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_dual import GlueProof
from noticer_core.receipt_glue_replay import attained
from noticer_core.receipt_glue_solve import verify
from noticer_core.receipt_limit_distribution import PlanLaw
from noticer_core.receipt_limit_enumerate import MAX_STEPS
from noticer_core.receipt_multi_contract import MultiProblem


@dataclass(frozen=True)
class LiftProof:
    """A certified prefix of histories and a law for every extended history."""

    upper: GlueProof
    laws: tuple[PlanLaw, ...]


def restriction(game: GlueGame, count: int) -> GlueGame:
    """Preserve the observer and public contract while dropping later histories."""
    if type(count) is not int or not 2 <= count < len(game.problem.worlds):
        raise ValueError("expected a proper prefix of modeled histories")
    return GlueGame(MultiProblem(game.problem.worlds[:count], game.problem.recipients),
                    game.observer)


def verify_lift(game: GlueGame, proof: LiftProof, budget: int = MAX_STEPS) -> bool:
    """Check the subset upper and the full-game lower without either optimizer."""
    try:
        base = restriction(game, len(proof.upper.laws))
        return (
            attained(game, proof.laws) == proof.upper.value
            and verify(base, proof.upper, budget=budget)
        )
    except (TypeError, ValueError):
        return False
