"""Connect structural bounds to independently replayable policy laws."""

from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_limit_distribution import PlanLaw
from noticer_core.receipt_support_indices import checked_subset
from noticer_core.receipt_support_joint import joint_laws
from noticer_core.receipt_support_joint_upper import joint_upper
from noticer_core.receipt_support_mix import uniform_first
from noticer_core.receipt_support_omission import complete_without
from noticer_core.receipt_support_restrict import subset_attained
from noticer_core.receipt_support_shape import recognize
from noticer_core.receipt_support_upper import first_choice_upper
from noticer_core.receipt_support_view import sees_hidden


def optimum(
    game: GlueGame, indices: tuple[int, ...],
) -> tuple[Fraction, tuple[PlanLaw, ...]]:
    """Return an exact value only when the finite-family lower meets the upper."""
    shape = recognize(game)
    chosen = checked_subset(len(shape.blocked), indices)
    kinds = tuple(shape.blocked[i] for i in chosen)
    distinct = frozenset(kinds)
    if sees_hidden(game.observer):
        value, laws = joint_upper(distinct), joint_laws(shape, kinds)
    else:
        value = first_choice_upper(shape.end, distinct)
        omitted = next((i for i in range(shape.end) if i not in distinct), None)
        laws = (uniform_first(shape, kinds) if omitted is None
                else complete_without(shape, kinds, omitted))
    if subset_attained(game, chosen, laws) != value:
        raise ValueError("constructed law does not attain the structural upper")
    return value, laws
