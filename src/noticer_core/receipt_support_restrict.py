"""Replay on a restriction while preserving the public contract and observer."""

from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_replay import attained
from noticer_core.receipt_limit_distribution import PlanLaw
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_replay import replay_law
from noticer_core.receipt_support_indices import checked_subset


def restrict(game: GlueGame, indices: tuple[int, ...]) -> GlueGame:
    chosen = checked_subset(len(game.problem.worlds), indices)
    return GlueGame(
        MultiProblem(tuple(game.problem.worlds[i] for i in chosen), game.problem.recipients),
        game.observer,
    )


def subset_attained(
    game: GlueGame, indices: tuple[int, ...], laws: tuple[PlanLaw, ...],
) -> Fraction:
    chosen = checked_subset(len(game.problem.worlds), indices)
    if type(laws) is not tuple or len(laws) != len(chosen):
        raise ValueError("expected exactly one local law per selected history")
    if len(chosen) == 1:
        return replay_law(game.problem, game.observer, chosen[0], laws[0])[1]
    return attained(restrict(game, chosen), laws)
