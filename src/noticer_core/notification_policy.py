"""Fixed and fully enumerated start-time comparators."""

from noticer_core.notification_contract import DEADLINE, READY_BY

POLICIES = ("immediate", "reserve-0", "reserve-1", "reserve-2", "public-window")


def first_slot(policy: str, ready: int) -> int:
    if policy == "immediate":
        return ready
    if policy == "public-window":
        return READY_BY
    if policy in ("reserve-0", "reserve-1", "reserve-2"):
        return DEADLINE - int(policy[-1])
    raise ValueError("unknown notification policy")
