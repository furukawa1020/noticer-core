"""Logical receipt trace under the specified decoded observer projection."""

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_limit_schedule import Schedule
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_observer import validate_view
from noticer_core.receipt_multi_schedule import checked_delivery


def project_plan(
    problem: MultiProblem, observer: Observer, world: int, plan: Schedule
) -> tuple[Trace, bool]:
    """Keep the utility bit out of the trace unless failure is announced."""
    validate_view(problem, observer)
    success = checked_delivery(problem, world, plan)
    receivers = dict(problem.recipients)
    trace = tuple(sorted(
        (slot, receivers[action], action)
        for action, slot in plan if receivers[action] in observer.receivers
    ))
    if observer.announce_failure and not success:
        trace += ((len(problem.worlds[world].capacities), "", "failure"),)
    return trace, success
