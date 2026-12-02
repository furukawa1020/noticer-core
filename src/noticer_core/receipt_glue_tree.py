"""A lexicographic path connects every common observation prefix class."""

from dataclasses import dataclass
from itertools import pairwise

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.shared_slot_contract import SharedSlotCase

Word = tuple[tuple[str, ...], ...]


@dataclass(frozen=True)
class Link:
    left: int
    right: int
    depth: int


def word(tape: SharedSlotCase) -> Word:
    """Current readiness encoded canonically in every slot."""
    return tuple(tuple(sorted(a.name for a in tape.actions if i in a.slots))
                 for i in range(len(tape.capacities)))


def prefix_tree(game: GlueGame) -> tuple[Link, ...]:
    """Every observation-prefix class is contiguous in this path."""
    words = tuple(word(w) for w in game.problem.worlds)
    order = sorted(range(len(words)), key=lambda i: (words[i], i))
    return tuple(Link(i, j, next((
        t for t, pair in enumerate(zip(words[i], words[j], strict=True))
        if pair[0] != pair[1]
    ), len(words[i]))) for i, j in pairwise(order))
