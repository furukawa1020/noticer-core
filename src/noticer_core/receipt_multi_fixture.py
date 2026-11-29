"""Realize a small success incidence using visible and shadow unit actions."""

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase

VISIBLE = Observer(frozenset({"visible"}))
JOINT = Observer(frozenset({"visible", "shadow"}))


def incidence_game(slots: int, allowed: tuple[int, ...]) -> MultiProblem:
    """A complete plan can schedule the visible action exactly in each row's bits."""
    if type(slots) is not int or not 2 <= slots <= 5 or any(
        type(row) is not int or not 0 <= row < 1 << slots for row in allowed
    ):
        raise ValueError("invalid success incidence")
    all_slots = tuple(range(slots))
    names = tuple(f"b{i}" for i in range(1, slots))
    worlds = []
    for row in allowed:
        blocked = tuple(i for i in all_slots if not row & (1 << i))
        hidden = tuple(
            SharedAction(name, slots - 1, (blocked[j],) if j < len(blocked) else all_slots)
            for j, name in enumerate(names)
        )
        visible = SharedAction("a", slots - 1, all_slots if row else ())
        worlds.append(SharedSlotCase((1,) * slots, (visible, *hidden)))
    return MultiProblem(tuple(worlds), (("a", "visible"), *((name, "shadow") for name in names)))


def missing_one(n: int = 3) -> MultiProblem:
    """Each world excludes one different otherwise shared visible completion slot."""
    return incidence_game(n, tuple(((1 << n) - 1) ^ (1 << i) for i in range(n)))
