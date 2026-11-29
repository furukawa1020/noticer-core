"""Replay each world law without assuming a reported trace signature."""

from fractions import Fraction

from noticer_core.receipt_limit_distribution import PlanLaw
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_projection import project_plan
from noticer_core.slot_mix_probability import is_distribution


def replay_law(
    problem: MultiProblem, observer: Observer, index: int, law: PlanLaw
) -> tuple[dict[Trace, Fraction], Fraction]:
    """Keep failed outcomes in the same unconditional histogram."""
    if not is_distribution(tuple(weight for _, weight in law), len(law)):
        raise ValueError("invalid plan weights")
    output: dict[Trace, Fraction] = {}
    success = Fraction()
    for plan, weight in law:
        trace, complete = project_plan(problem, observer, index, plan)
        if weight:
            output[trace] = output.get(trace, Fraction()) + weight
        if complete:
            success += weight
    return output, success
