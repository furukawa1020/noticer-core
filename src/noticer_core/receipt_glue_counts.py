"""Measure local catalog sizes without constructing the global product."""

from math import prod

from noticer_core.receipt_glue_catalog import catalog
from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_lp import program_for
from noticer_core.receipt_glue_tree import prefix_tree
from noticer_core.receipt_limit_enumerate import MAX_STEPS, enumerate_schedules


def counts(game: GlueGame) -> dict[str, int | list[int]]:
    """Report the Cartesian baseline's raw size, not its measured running time."""
    raw = [sum(1 for _ in enumerate_schedules(tape)) for tape in game.problem.worlds]
    tree = prefix_tree(game)
    local = catalog(game, tree, MAX_STEPS)
    lp, _ = program_for(local, tree)
    return {
        "per_history": raw, "local_scan": sum(raw), "raw_product": prod(raw),
        "lp_columns": len(lp.rows[0]), "lp_rows": len(lp.rows), "links": len(tree),
    }
