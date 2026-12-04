"""A feasible restricted column set without guessing the optimum."""

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_tokens import LocalPlan, summarize

ColumnSets = tuple[tuple[LocalPlan, ...], ...]


def initial(game: GlueGame) -> ColumnSets:
    """Every admitted history can follow the same silent plan."""
    return tuple((summarize(game, i, ()),) for i in range(len(game.problem.worlds)))
