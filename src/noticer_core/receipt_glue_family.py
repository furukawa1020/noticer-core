"""Realize the theorem's same-receipt counterexample as a finite game."""

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def same_receipt(n: int) -> GlueGame:
    """Each omitted world permits a different common first hidden send."""
    if type(n) is not int or not 3 <= n <= 4:
        raise ValueError("construction supports three or four distinct histories")
    hidden = tuple(f"b{i}" for i in range(n))
    worlds = tuple(
        SharedSlotCase(
            (1,) * (n + 1),
            (SharedAction("a", n, (n,)), *(
                SharedAction(name, n, (0, 1) if i == j else (0, *range(2, n)))
                for j, name in enumerate(hidden)
            )),
        ) for i in range(n)
    )
    return GlueGame(MultiProblem(worlds, (("a", "visible"), *(
        (name, "shadow") for name in hidden
    ))), Observer(frozenset({"visible"})))
