"""Independently verify each legal ternary column against the proposed bound."""

from fractions import Fraction
from itertools import product

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.receipt_tri_enumerate import MAX_TUPLES
from noticer_core.receipt_tri_witness import TripleProof
from noticer_core.slot_mix_probability import is_distribution


def verify_upper(
    game: TripleGame, observer: Observer, proof: TripleProof, budget: int, *, seedwise: bool
) -> bool:
    """Use independent Cartesian generation and prefix signatures, not tableau rows."""
    if type(budget) is not int or not 0 < budget <= MAX_TUPLES:
        raise ValueError("invalid upper work bound")
    if (
        not is_distribution(proof.history_weights, 3)
        or type(proof.value) is not Fraction or not 0 <= proof.value <= 1
        or type(proof.potentials) is not tuple or len(proof.potentials) != 2
    ):
        return False
    prices = tuple(dict(rows) for rows in proof.potentials)
    if any(len(price) != len(rows) or any(type(x) is not Fraction for x in price.values())
           for price, rows in zip(prices, proof.potentials, strict=True)):
        return False
    names = dict(game.problem.recipients)
    worlds = game.problem.worlds

    def world_rows(i: int) -> tuple:
        world = worlds[i]
        axes = [(-1, *action.slots) for action in world.actions]
        result = []
        for slots in product(*axes):
            if any(slots.count(t) > cap for t, cap in enumerate(world.capacities)):
                continue
            placements = tuple(
                (action.name, t)
                for action, t in zip(world.actions, slots, strict=True) if t >= 0
            )
            views = tuple(tuple(sorted(a.name for a in world.actions if t in a.slots))
                          for t in range(game.horizon))
            decisions = tuple(frozenset(name for name, at in placements if at == t)
                              for t in range(game.horizon))
            complete = -1 not in slots
            trace = tuple(sorted((t, names[name], name) for name, t in placements
                                 if names[name] in observer.receivers))
            if observer.announce_failure and not complete:
                trace += ((game.horizon, "", "failure"),)
            result.append((views, decisions, trace, proof.history_weights[i] * complete))
        return tuple(result)

    seen = set()
    for index, paths in enumerate(product(*(world_rows(i) for i in range(3)))):
        if index >= budget:
            raise ReceiptCutoff("independent ternary bound budget exhausted")
        if any(
            paths[i][0][:t + 1] == paths[j][0][:t + 1] and paths[i][1][t] != paths[j][1][t]
            for i, j in ((0, 1), (0, 2), (1, 2)) for t in range(game.horizon)
        ):
            continue
        a, b, c = (row[2] for row in paths)
        if seedwise and not a == b == c:
            continue
        seen.update((a, b, c))
        if any(trace not in price for trace in (a, b, c) for price in prices):
            return False
        bound = sum(row[3] for row in paths)
        bound += prices[0][a] - prices[0][b] + prices[1][a] - prices[1][c]
        if bound > proof.value:
            return False
    return all(price.keys() == seen for price in prices)
