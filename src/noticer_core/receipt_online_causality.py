"""Causality for two deterministic paths with perfect private memory."""

from noticer_core.receipt_limit_schedule import Schedule, schedule_success
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.shared_slot_contract import SharedSlotCase

PlanPair = tuple[Schedule, Schedule]


def readiness(world: SharedSlotCase, slot: int) -> frozenset[str]:
    """The input is current readiness of each action, never remaining eligibility."""
    return frozenset(item.name for item in world.actions if slot in item.slots)


def is_causal(game: OnlineGame, plans: PlanPair) -> bool:
    """No differing choices are allowed while the private prefixes coincide."""
    if type(plans) is not tuple or len(plans) != 2:
        return False
    left, right = game.instance.worlds
    try:
        schedule_success(left, plans[0])
        schedule_success(right, plans[1])
    except (ValueError, TypeError):
        return False
    for slot in range(game.horizon):
        if readiness(left, slot) != readiness(right, slot):
            break
        a = {name for name, placed in plans[0] if slot == placed}
        b = {name for name, placed in plans[1] if slot == placed}
        if a != b:
            return False
    return True
