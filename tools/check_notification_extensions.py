"""Check the coverage and advertised values of the two synthetic extensions."""

import argparse
from itertools import combinations, product
from pathlib import Path

from noticer_core.notification_distribution import tv
from noticer_core.slot_mix_json import MAX_BUNDLE_BYTES, decode_json


def load(path: Path) -> dict:
    with path.open("rb") as stream:
        return decode_json(stream.read(MAX_BUNDLE_BYTES + 1))


def check_capacity(data: dict) -> None:
    if (
        data["schema"] != "local-notification-reservation.v1"
        or data["synthetic_inputs"] is not True
    ):
        raise ValueError("wrong capacity scope")
    grid = data["grid"]
    choices = tuple(c for n in (1, 2, 3) for c in combinations((3, 4, 5), n))
    observed = [(tuple(row["primary"]), tuple(row["secondary"])) for row in grid["rows"]]
    if observed != list(product(choices, repeat=2)):
        raise ValueError("capacity grid is missing registered inputs")
    matches, scarcity, complete = 0, 0, 0
    for row, (a, b) in zip(grid["rows"], observed, strict=True):
        optimal = 2 if len(set(a) | set(b)) >= 2 else 1
        if type(row["optimum"]) is not int or row["optimum"] != optimal:
            raise ValueError("wrong capacity bound")
        for mode in ("deadline_first", "scarce_first"):
            if type(row[mode]) is not int or not 1 <= row[mode] <= optimal:
                raise ValueError("impossible delivery count")
        matches += row["deadline_first"] == optimal
        scarcity += row["scarce_first"] == optimal
        complete += optimal == 2
    counts = grid["total"], grid["deadline_first_matches"], grid["scarce_first_matches"]
    if counts != (49, matches, scarcity) or grid["certified_complete"] != complete:
        raise ValueError("capacity counts disagree")
    example = data["example"]["lanes"]
    a, b, c = (example[k] for k in ("deadline_first", "scarce_first", "matching"))
    if b != c or [x["delivered"] for x in a] != [3, None]:
        raise ValueError("unexpected baseline evidence")
    if [x["delivered"] for x in c] != [4, 3]:
        raise ValueError("unexpected runtime delivery")


def check_correlation(data: dict) -> None:
    if data["role"] != "deliberately-constructed-control":
        raise ValueError("wrong correlation scope")
    worlds = data["branches"]
    if type(worlds) is not list or len(worlds) != 2:
        raise ValueError("missing correlation worlds")
    for w, records in enumerate(worlds):
        expected = [[[[1 + coin, 201]], [[4 + (coin ^ w), 201]]] for coin in (0, 1)]
        if records != expected:
            raise ValueError("unexpected correlation branch records")
    left, right = [tuple(tuple(tuple(map(tuple, lane)) for lane in row) for row in w)
                   for w in worlds]
    for i, field in enumerate(("primary_tv", "secondary_tv")):
        if data[field] != str(tv([r[i] for r in left], [r[i] for r in right])):
            raise ValueError("marginal TV does not match the logs")
    if data["joint_tv"] != str(tv(left, right)):
        raise ValueError("joint TV does not match the logs")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capacity", type=Path)
    parser.add_argument("correlation", type=Path)
    args = parser.parse_args()
    try:
        check_capacity(load(args.capacity))
        check_correlation(load(args.correlation))
    except (OSError, TypeError, ValueError, KeyError):
        print("rejected")
        return 2
    print("consistent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
