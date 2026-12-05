"""Recognize exactly the finite shared-slot blocker family."""

from dataclasses import dataclass

from noticer_core.receipt_glue_contract import GlueGame


@dataclass(frozen=True)
class BlockerShape:
    end: int
    hidden: tuple[str, ...]
    blocked: tuple[int, ...]


def recognize(game: GlueGame) -> BlockerShape:
    """Derive the blocked first action from each tape, not its position."""
    n = len(game.problem.worlds[0].capacities) - 1
    if n not in (3, 4):
        raise ValueError("unsupported horizon")
    hidden = tuple(f"b{i}" for i in range(n))
    if game.problem.recipients != (("a", "visible"), *((b, "shadow") for b in hidden)):
        raise ValueError("unexpected recipient map")
    blocked = []
    ordinary = (0, *range(2, n))
    for world in game.problem.worlds:
        if world.capacities != (1,) * (n + 1):
            raise ValueError("blocker construction requires unit slots")
        actions = {action.name: action for action in world.actions}
        if set(actions) != {"a", *hidden} or any(a.deadline != n for a in actions.values()):
            raise ValueError("unexpected public actions")
        visible = actions["a"].slots
        if visible != (n,) and (
            len(visible) != 2 or visible[-1] != n or not 1 <= visible[0] < n
        ):
            raise ValueError("unexpected visible action readiness")
        slots = tuple(actions[b].slots for b in hidden)
        if slots.count((0, 1)) != 1 or any(s not in ((0, 1), ordinary) for s in slots):
            raise ValueError("expected a unique slot-one blocker")
        blocked.append(slots.index((0, 1)))
    return BlockerShape(n, hidden, tuple(blocked))
