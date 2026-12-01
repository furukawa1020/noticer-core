"""Print counts that explain bounded solver status without using wall time."""

import json
from math import prod

from noticer_core.receipt_limit_enumerate import enumerate_schedules
from noticer_core.receipt_tri_edges import edges_for
from noticer_core.receipt_tri_enumerate import MAX_TUPLES
from noticer_core.receipt_tri_fixtures import JOINT, VISIBLE, ternary_gap
from noticer_core.receipt_tri_lp import MAX_COLUMNS, MAX_TRACE_LABELS
from noticer_core.receipt_tri_solve import solve


def report() -> dict:
    case = ternary_gap()
    count = prod(len(tuple(enumerate_schedules(world))) for world in case.problem.worlds)
    data = {}
    for name, observer in (("single", VISIBLE), ("joint", JOINT)):
        frontier = edges_for(case, observer, MAX_TUPLES)
        data[name] = {
            "columns": len(frontier) + 1,
            "trace_labels": len({trace for edge in frontier for trace in edge.traces}),
            "status": solve(case, observer).status,
        }
    return {
        "raw_schedule_tuples": count,
        "caps": {"columns": MAX_COLUMNS, "labels": MAX_TRACE_LABELS},
        "views": data,
    }


if __name__ == "__main__":
    print(json.dumps(report(), sort_keys=True))
