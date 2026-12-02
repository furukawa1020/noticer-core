"""Local signatures are projected trace plus incident action prefixes."""

from dataclasses import dataclass

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_tree import Link
from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_limit_schedule import Schedule
from noticer_core.receipt_multi_projection import project_plan


@dataclass(frozen=True)
class LocalPlan:
    schedule: Schedule
    trace: Trace
    success: bool


def truncate(plan: Schedule, depth: int) -> Schedule:
    """A partial tuple still determines the waits before the cut."""
    return tuple(event for event in plan if event[1] < depth)


def depths(links: tuple[Link, ...], index: int) -> tuple[int, ...]:
    """Only the largest incident prefix is needed to distinguish plans."""
    return tuple(sorted({edge.depth for edge in links if index in (edge.left, edge.right)}))


def summarize(game: GlueGame, index: int, schedule: Schedule) -> LocalPlan:
    trace, success = project_plan(game.problem, game.observer, index, schedule)
    return LocalPlan(schedule, trace, success)
