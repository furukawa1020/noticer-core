"""Registered eight-history stress cases, with an optional independent proof."""

import argparse
import json
from math import prod
from pathlib import Path
from typing import Any

from noticer_core.receipt_glue_bundle import dump
from noticer_core.receipt_glue_catalog import catalog
from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_dual import GlueProof
from noticer_core.receipt_glue_family import same_receipt
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_glue_tree import prefix_tree
from noticer_core.receipt_limit_enumerate import MAX_STEPS, enumerate_schedules
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def eight_histories(reveal: int) -> GlueGame:
    """Each of four histories has a distinct variant with an extra visible opportunity."""
    if type(reveal) is not int or reveal not in (1, 2, 3):
        raise ValueError("expected a registered reveal slot")
    base = same_receipt(4)
    tapes = base.problem.worlds
    variants = tuple(
        SharedSlotCase(tape.capacities, (SharedAction("a", 4, (reveal, 4)), *tape.actions[1:]))
        for tape in tapes
    )
    return GlueGame(MultiProblem((*tapes, *variants), base.problem.recipients), base.observer)


def stress_report() -> tuple[dict[str, Any], GlueGame, GlueProof]:
    """Compare all three reveal slots, not only the successful cases."""
    rows = []
    first = None
    for reveal in (1, 2, 3):
        game = eight_histories(reveal)
        paths = [sum(1 for _ in enumerate_schedules(tape)) for tape in game.problem.worlds]
        size = 1 + sum(len(bucket) for bucket in catalog(game, prefix_tree(game), MAX_STEPS))
        checked = solve(game)
        rows.append({
            "first_extra_opportunity": reveal,
            "histories": len(game.problem.worlds),
            "distinct_histories": len(set(game.problem.worlds)),
            "local_count": sum(paths),
            "raw_product_not_enumerated": str(prod(paths)),
            "candidate_columns": size,
            "status": checked.status,
            "value": None if checked.proof is None else str(checked.proof.value),
        })
        if reveal == 1 and checked.proof is not None:
            first = game, checked.proof
    if first is None:
        raise RuntimeError("registered witness did not verify")
    data = {"schema": "synthetic-prefix-gluing-stress.v1", "empirical": False, "cases": rows}
    return data, *first


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--proof", type=Path)
    args = parser.parse_args()
    report, game, cert = stress_report()
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_bytes((json.dumps(report, sort_keys=True, indent=2) + "\n").encode())
    if args.proof is not None:
        args.proof.parent.mkdir(parents=True, exist_ok=True)
        args.proof.write_bytes(dump(game, cert))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
