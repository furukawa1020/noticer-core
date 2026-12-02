"""Verify unconditional local laws and both pushforwards."""

from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_tokens import truncate
from noticer_core.receipt_glue_tree import prefix_tree
from noticer_core.receipt_limit_distribution import PlanLaw
from noticer_core.receipt_multi_replay import replay_law
from noticer_core.slot_mix_probability import is_distribution


def prefix_histogram(law: PlanLaw, extent: int) -> dict:
    """Select the early send decisions without conditioning on success."""
    result = {}
    for plan, mass in law:
        if mass:
            key = truncate(plan, extent)
            result[key] = result.get(key, Fraction()) + mass
    return result


def attained(game: GlueGame, laws: tuple[PlanLaw, ...]) -> Fraction:
    """Reject private-history decisions that cannot arise from one causal law."""
    if type(laws) is not tuple or len(laws) != len(game.problem.worlds):
        raise ValueError("missing local law")
    values = []
    receipts = []
    for i, law in enumerate(laws):
        if not is_distribution(tuple(weight for _, weight in law), len(law)):
            raise ValueError("invalid probability law")
        trace, success = replay_law(game.problem, game.observer, i, law)
        values.append(success)
        receipts.append(trace)
    for edge in prefix_tree(game):
        if receipts[edge.left] != receipts[edge.right]:
            raise ValueError("receiver histograms differ")
        if prefix_histogram(laws[edge.left], edge.depth) != prefix_histogram(
            laws[edge.right], edge.depth
        ):
            raise ValueError("causal prefix laws differ")
    return min(values)
