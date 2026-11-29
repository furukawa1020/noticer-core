"""Validate one history's complete or deliberately partial plan."""

from noticer_core.receipt_limit_schedule import Schedule, schedule_success
from noticer_core.receipt_multi_contract import MultiProblem


def checked_delivery(problem: MultiProblem, world: int, plan: Schedule) -> bool:
    """Malformed world IDs never refer to valid plans."""
    if type(world) is not int or not 0 <= world < len(problem.worlds):
        raise ValueError("unknown history")
    return schedule_success(problem.worlds[world], plan)
