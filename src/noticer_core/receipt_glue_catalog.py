"""Capacity-pruned local enumeration and exact dominance compression."""

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_tokens import LocalPlan, depths, summarize, truncate
from noticer_core.receipt_glue_tree import Link
from noticer_core.receipt_limit_enumerate import enumerate_schedules


def catalog(
    game: GlueGame, links: tuple[Link, ...], work: int
) -> tuple[tuple[LocalPlan, ...], ...]:
    """Never form a Cartesian product of histories' path lists."""
    result = []
    for i, world in enumerate(game.problem.worlds):
        selected = {}
        cutoff = max(depths(links, i), default=0)
        for plan in enumerate_schedules(world, max_steps=work):
            row = summarize(game, i, plan)
            signature = row.trace, truncate(plan, cutoff)
            previous = selected.get(signature)
            if previous is None or row.success and not previous.success:
                selected[signature] = row
        result.append(tuple(selected.values()))
    return tuple(result)
