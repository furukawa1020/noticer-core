"""Re-express the K29 eight-history case without importing its CLI."""

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_family import same_receipt
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def eight_histories(reveal: int) -> GlueGame:
    """The exact four base tapes and four late visible-opportunity variants."""
    if type(reveal) is not int or reveal not in (1, 2, 3):
        raise ValueError("expected a registered reveal slot")
    base = same_receipt(4)
    tapes = base.problem.worlds
    variants = tuple(
        SharedSlotCase(tape.capacities, (SharedAction("a", 4, (reveal, 4)), *tape.actions[1:]))
        for tape in tapes
    )
    return GlueGame(MultiProblem((*tapes, *variants), base.problem.recipients), base.observer)
