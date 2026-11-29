"""Independently bound any common trace law by a weighted-history score."""

from fractions import Fraction
from itertools import product

from noticer_core.receipt_limit_enumerate import MAX_STEPS, ReceiptCutoff
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_observer import validate_view
from noticer_core.slot_mix_probability import is_distribution


def independent_upper(
    problem: MultiProblem, observer: Observer, weights: tuple[Fraction, ...], max_steps: int
) -> Fraction:
    """Use separate Cartesian checking, not the catalog, pruning, or simplex."""
    if not is_distribution(weights, len(problem.worlds)):
        raise ValueError("invalid upper-bound weights")
    if type(max_steps) is not int or not 0 < max_steps <= MAX_STEPS:
        raise ValueError("invalid upper-bound budget")
    validate_view(problem, observer)
    recipient = dict(problem.recipients)
    common: dict[Trace, Fraction] | None = None
    for world, weight in zip(problem.worlds, weights, strict=True):
        available: dict[Trace, bool] = {}
        domains = [(-1, *action.slots) for action in world.actions]
        for index, slots in enumerate(product(*domains)):
            if index >= max_steps:
                raise ReceiptCutoff("upper-bound checker ran out of work")
            if any(slots.count(i) > cap for i, cap in enumerate(world.capacities)):
                continue
            success = -1 not in slots
            trace = tuple(sorted(
                (slot, recipient[action.name], action.name)
                for action, slot in zip(world.actions, slots, strict=True)
                if slot >= 0 and recipient[action.name] in observer.receivers
            ))
            if observer.announce_failure and not success:
                trace += ((len(world.capacities), "", "failure"),)
            available[trace] = success or available.get(trace, False)
        if common is None:
            common = {trace: weight * complete for trace, complete in available.items()}
        else:
            common = {
                trace: previous + weight * available[trace]
                for trace, previous in common.items() if trace in available
            }
    if not common:
        raise ValueError("no common trace")
    return max(common.values())
