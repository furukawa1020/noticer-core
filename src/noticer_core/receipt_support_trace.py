"""Build an illustrative first divergent receipt on two legal complete plans."""

from typing import Any

from noticer_core.receipt_multi_projection import project_plan
from noticer_core.receipt_support_cases import fixture
from noticer_core.receipt_support_first import local_plan
from noticer_core.receipt_support_shape import recognize


def example() -> dict[str, Any]:
    """Compare two complete schedules with the same slot-zero decision."""
    game = fixture("eight-3", "joint")
    shape = recognize(game)
    left, right = 0, 1
    incompatible = (shape.blocked[left], shape.blocked[right])
    first = next(i for i in range(shape.end) if i not in incompatible)
    traces = []
    for i in (left, right):
        trace, complete = project_plan(
            game.problem, game.observer, i, local_plan(shape, shape.blocked[i], first),
        )
        if not complete:
            raise ValueError("illustrative local completion failed")
        traces.append(trace)
    divergent = next((a, b) for a, b in zip(*traces, strict=True) if a != b)
    slot = min(a[0] for a in divergent)
    return {
        "left_history": left,
        "right_history": right,
        "first_choice": shape.hidden[first],
        "first_divergent_slot": slot,
        "left_prefix": tuple(e for e in traces[0] if e[0] <= slot),
        "right_prefix": tuple(e for e in traces[1] if e[0] <= slot),
    }
