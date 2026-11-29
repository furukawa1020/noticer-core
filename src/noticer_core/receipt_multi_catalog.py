"""Enumerate common observable traces, retaining the best plan per world."""

from dataclasses import dataclass

from noticer_core.receipt_limit_enumerate import enumerate_schedules
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_limit_schedule import Schedule
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_projection import project_plan


@dataclass(frozen=True)
class TraceChoice:
    """A common observable symbol and the best witnesses for its utility."""

    trace: Trace
    mask: int
    plans: tuple[Schedule, ...]


def common_catalog(
    problem: MultiProblem, observer: Observer, *, max_steps: int
) -> tuple[TraceChoice, ...]:
    """No symbol can receive mass if it is unavailable in any world."""
    tables: list[dict[Trace, tuple[bool, Schedule]]] = []
    for idx, world in enumerate(problem.worlds):
        table: dict[Trace, tuple[bool, Schedule]] = {}
        for plan in enumerate_schedules(world, max_steps=max_steps):
            trace, success = project_plan(problem, observer, idx, plan)
            if trace not in table or success and not table[trace][0]:
                table[trace] = success, plan
        tables.append(table)
    shared = set(tables[0]).intersection(*tables[1:])
    return tuple(
        TraceChoice(
            trace,
            sum(1 << i for i, table in enumerate(tables) if table[trace][0]),
            tuple(table[trace][1] for table in tables),
        ) for trace in sorted(shared)
    )
