"""Two controls that isolate foresight and seedwise matching."""

from noticer_core.receipt_limit_contract import ReceiptProblem
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase

SINGLE = Observer(frozenset({"visible"}))
JOINT = Observer(frozenset({"visible", "shadow"}))


def _game(left: tuple, right: tuple) -> OnlineGame:
    worlds = tuple(
        SharedSlotCase(
            (1, 1, 1),
            tuple(SharedAction(name, 2, slots) for name, slots in zip("abc", row, strict=True)),
        ) for row in (left, right)
    )
    return OnlineGame(ReceiptProblem(worlds, (("a", "visible"), ("b", "shadow"), ("c", "shadow"))))


def unseen_future() -> OnlineGame:
    """The hidden action needed at slot zero differs; the visible one waits at slot two."""
    return _game(((2,), (0, 1), (0,)), ((2,), (0,), (0, 1)))


def swapped_traces() -> OnlineGame:
    """Both first actions always succeed, but they reverse the visible trace order."""
    return _game(((1, 2), (0, 1), (0, 2)), ((1, 2), (0, 2), (0, 1)))
