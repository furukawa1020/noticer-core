"""A registered three-history family with hidden early actions."""

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase

VISIBLE = Observer(frozenset({"visible"}))
JOINT = Observer(frozenset({"visible", "shadow"}))
RECIPIENTS = (("a", "visible"), ("b", "shadow"), ("c", "shadow"))
READY_SETS = ((0,), (0, 1), (0, 2), (0, 1, 2))


def tape(b: tuple[int, ...], c: tuple[int, ...]) -> SharedSlotCase:
    """One visible late action and two hidden actions ready in slot zero."""
    return SharedSlotCase(
        (1, 1, 1), (SharedAction("a", 2, (1, 2)), SharedAction("b", 2, b), SharedAction("c", 2, c))
    )


def ternary_gap() -> TripleGame:
    """Two opposite swap cases and one where completion requires late receipt."""
    left = tape((0, 1), (0, 2))
    right = tape((0, 2), (0, 1))
    late = tape((0, 1), (0, 1))
    return TripleGame(MultiProblem((left, right, late), RECIPIENTS))
