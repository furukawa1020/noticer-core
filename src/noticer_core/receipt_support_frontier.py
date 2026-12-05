"""Find the boundary between sufficient upper sets and strictly weaker sets."""

from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_support_joint_upper import joint_upper
from noticer_core.receipt_support_shape import recognize
from noticer_core.receipt_support_subsets import MAX_SUBSETS, universe
from noticer_core.receipt_support_upper import first_choice_upper
from noticer_core.receipt_support_view import sees_hidden


def frontier(
    game: GlueGame, budget: int = MAX_SUBSETS,
) -> tuple[tuple[tuple[int, ...], ...], tuple[tuple[int, ...], ...]]:
    """Return inclusion-minimal tight cores and inclusion-maximal weaker sets."""
    shape = recognize(game)
    grid = universe(len(shape.blocked), budget)
    observed = sees_hidden(game.observer)

    def value(kinds: frozenset[int]) -> Fraction:
        return joint_upper(kinds) if observed else first_choice_upper(shape.end, kinds)

    target = value(frozenset(shape.blocked))
    exact = set()
    for row in grid:
        kinds = frozenset(shape.blocked[i] for i in row)
        if value(kinds) == target:
            exact.add(row)
    cores = tuple(row for row in grid if row in exact and not any(
        row[:i] + row[i + 1:] in exact for i in range(len(row))
    ))
    weaker = tuple(row for row in grid if row not in exact and not any(
        tuple(sorted((*row, i))) not in exact for i in range(len(shape.blocked)) if i not in row
    ))
    return cores, weaker
