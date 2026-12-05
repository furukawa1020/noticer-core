"""Record each nonempty subset and independently replay its attained value."""

from dataclasses import dataclass
from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_support_evaluate import optimum
from noticer_core.receipt_support_shape import recognize
from noticer_core.receipt_support_subsets import MAX_SUBSETS, universe


@dataclass(frozen=True)
class AuditRow:
    indices: tuple[int, ...]
    kinds: tuple[int, ...]
    value: Fraction


def audit(game: GlueGame, budget: int = MAX_SUBSETS) -> tuple[AuditRow, ...]:
    shape = recognize(game)
    return tuple(
        AuditRow(indices, tuple(sorted({shape.blocked[i] for i in indices})),
                 optimum(game, indices)[0])
        for indices in universe(len(shape.blocked), budget)
    )
