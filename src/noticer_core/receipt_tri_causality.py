"""Check path decisions against full local readiness prefixes."""

from noticer_core.receipt_limit_schedule import Schedule, schedule_success
from noticer_core.receipt_online_causality import readiness
from noticer_core.receipt_tri_contract import TripleGame

Plans = tuple[Schedule, Schedule, Schedule]


def prefix_lengths(game: TripleGame) -> tuple[tuple[int, int, int], ...]:
    """Return each pair and the first time they can distinguish their inputs."""
    worlds = game.problem.worlds
    return tuple(
        (i, j, next((t for t in range(game.horizon)
                     if readiness(worlds[i], t) != readiness(worlds[j], t)), game.horizon))
        for i, j in ((0, 1), (0, 2), (1, 2))
    )


def joint_causal(
    game: TripleGame, plans: Plans,
    limits: tuple[tuple[int, int, int], ...] | None = None,
) -> bool:
    """Reject differing actions while the private observation prefixes coincide."""
    if type(plans) is not tuple or len(plans) != 3:
        return False
    try:
        for world, plan in zip(game.problem.worlds, plans, strict=True):
            schedule_success(world, plan)
    except (ValueError, TypeError):
        return False
    for i, j, end in prefix_lengths(game) if limits is None else limits:
        if tuple(row for row in plans[i] if row[1] < end) != tuple(
            row for row in plans[j] if row[1] < end
        ):
            return False
    return True
