"""Check all four-by-four incidence cases at matrix level, not schedule replay."""

import argparse
import json
from fractions import Fraction
from itertools import combinations
from pathlib import Path

from noticer_core.slot_mix_simplex import pack_fractionally


def compare_incidence() -> dict[str, int | str]:
    """Independently check the matrix primal and dual without scheduling assumptions."""
    totals = {"cases": 0, "overestimates": 0, "ties": 0, "all_pairs_one_but_full_lower": 0}
    gap = Fraction()
    for rows in combinations(range(1, 16), 4):
        masks = tuple(sorted({
            sum(1 << i for i, row in enumerate(rows) if row & (1 << j))
            for j in range(4)
        } - {0}))
        pack = pack_fractionally(masks, 4, 200)
        primary = tuple(weight / pack.objective for weight in pack.policy_weights)
        dual = tuple(weight / pack.objective for weight in pack.tape_weights)
        lower = min(sum(
            mass for mask, mass in zip(masks, primary, strict=True) if mask & (1 << h)
        ) for h in range(4))
        upper = max(sum(dual[h] for h in range(4) if mask & (1 << h)) for mask in masks)
        if (
            not all(mass >= 0 for mass in (*primary, *dual))
            or sum(primary) != 1 or sum(dual) != 1 or lower != upper
        ):
            raise RuntimeError("invalid checked matrix optimum")
        pair = min(Fraction(1) if a & b else Fraction(1, 2) for a, b in combinations(rows, 2))
        if pair < lower:
            raise RuntimeError("proper subset produced a lower value")
        totals["cases"] += 1
        totals["overestimates" if pair > lower else "ties"] += 1
        totals["all_pairs_one_but_full_lower"] += pair == 1 and lower < 1
        gap = max(gap, pair - lower)
    return {**totals, "max_gap": str(gap)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    path = parser.parse_args().output
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "schema": "synthetic-four-history-incidence.v1",
        "scope": "matrix_only_not_schedule_replay",
        "results": compare_incidence(),
    }
    path.write_bytes((json.dumps(data, sort_keys=True, indent=2) + "\n").encode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
