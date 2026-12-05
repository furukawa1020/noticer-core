"""A common slot-zero choice and its local completion."""

from noticer_core.receipt_limit_schedule import Schedule
from noticer_core.receipt_support_shape import BlockerShape


def local_plan(shape: BlockerShape, blocked: int, first: int) -> Schedule:
    """Send the approved visible action at its last slot even in failed branches."""
    if any(type(i) is not int or not 0 <= i < shape.end for i in (blocked, first)):
        raise ValueError("unknown hidden action")
    plan = [("a", shape.end), (shape.hidden[first], 0)]
    if blocked != first:
        plan.append((shape.hidden[blocked], 1))
        rest = tuple(b for i, b in enumerate(shape.hidden) if i not in (first, blocked))
        plan.extend(zip(rest, range(2, shape.end), strict=True))
    return tuple(sorted(plan))
