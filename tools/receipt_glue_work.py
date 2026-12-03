"""Report deterministic candidate caps and deliberately incomplete checks."""

import json

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_counts import counts
from noticer_core.receipt_glue_family import same_receipt
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_tri_fixtures import JOINT, VISIBLE, ternary_gap


def report() -> dict:
    case = ternary_gap().problem
    instances = {
        "visible": GlueGame(case, VISIBLE), "joint": GlueGame(case, JOINT),
        "four": same_receipt(4),
    }
    return {
        key: {**counts(game), "cutoff": solve(game, check=1).status}
        for key, game in instances.items()
    }


if __name__ == "__main__":
    print(json.dumps(report(), sort_keys=True))
