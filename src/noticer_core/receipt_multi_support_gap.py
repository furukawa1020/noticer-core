"""A family with a shared full plan on every proper subset, but not globally."""

from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def support_gap(n: int = 3) -> MultiProblem:
    """One visible unit action; each private history excludes one receipt slot."""
    if type(n) is not int or not 3 <= n <= 5:
        raise ValueError("support-gap construction expects three to five histories")
    tapes = tuple(
        SharedSlotCase(
            (1,) * n, (SharedAction("a", n - 1, tuple(i for i in range(n) if i != missing)),)
        ) for missing in range(n)
    )
    return MultiProblem(tapes, (("a", "visible"),))
