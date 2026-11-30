"""Independently check all legal causal choices using a Cartesian replay."""

from fractions import Fraction
from itertools import product

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_limit_observer import Observer, check_observer
from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_limit_schedule import Schedule
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.receipt_online_pairs import MAX_PAIRS
from noticer_core.receipt_online_potential import Potential


def verify_upper(
    game: OnlineGame, observer: Observer, q: Fraction, value: Fraction, witness: Potential,
    *, seedwise: bool, budget: int
) -> bool:
    """No cycle or optimization constructor is used for this check."""
    if type(budget) is not int or not 0 < budget <= MAX_PAIRS:
        raise ValueError("invalid upper verification budget")
    check_observer(game.instance, observer)
    if (
        type(q) is not Fraction or not 0 <= q <= 1
        or type(value) is not Fraction or not 0 <= value <= 1
        or type(witness) is not tuple or type(seedwise) is not bool
    ):
        return False
    labels = dict(witness)
    if len(labels) != len(witness) or any(type(x) is not Fraction for x in labels.values()):
        return False
    worlds = game.instance.worlds
    names = dict(game.instance.recipients)
    common = next((slot for slot in range(game.horizon) if {
        a.name for a in worlds[0].actions if slot in a.slots
    } != {a.name for a in worlds[1].actions if slot in a.slots}), game.horizon)

    def alternatives(world_id: int) -> tuple[tuple[Schedule, Trace, bool], ...]:
        world = worlds[world_id]
        rows = []
        for raw in product(*[(-1, *a.slots) for a in world.actions]):
            if any(raw.count(i) > cap for i, cap in enumerate(world.capacities)):
                continue
            plan = tuple(sorted(
                (a.name, slot) for a, slot in zip(world.actions, raw, strict=True) if slot >= 0
            ))
            success = -1 not in raw
            trace = tuple(sorted(
                (slot, names[name], name)
                for name, slot in plan if names[name] in observer.receivers
            ))
            if observer.announce_failure and not success:
                trace += ((game.horizon, "", "failure"),)
            rows.append((plan, trace, success))
        return tuple(rows)

    seen = set()
    for idx, (left, right) in enumerate(product(alternatives(0), alternatives(1))):
        if idx >= budget:
            raise ReceiptCutoff("upper check budget exhausted")
        p, x, a = left
        r, y, b = right
        if tuple(s for s in p if s[1] < common) != tuple(s for s in r if s[1] < common):
            continue
        if seedwise and x != y:
            continue
        if x not in labels or y not in labels:
            return False
        seen.update((x, y))
        if q * a + (1 - q) * b + labels[x] - labels[y] > value:
            return False
    return seen == labels.keys()
