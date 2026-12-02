"""Independently maximize each world's adjusted reward over local plans."""

from fractions import Fraction
from itertools import product

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_dual import GlueProof
from noticer_core.receipt_glue_tree import prefix_tree
from noticer_core.receipt_limit_enumerate import MAX_STEPS, ReceiptCutoff
from noticer_core.slot_mix_probability import is_distribution


def upper_bound(game: GlueGame, proof: GlueProof, budget: int) -> Fraction:
    """Check all local plans by a Cartesian scan within each world, never across worlds."""
    if type(budget) is not int or not 0 < budget <= MAX_STEPS:
        raise ValueError("invalid verifier budget")
    if not is_distribution(proof.weights, len(game.problem.worlds)):
        raise ValueError("invalid history weights")
    links = set(prefix_tree(game))
    labels = set()
    for row in proof.prices:
        label = row.label
        if (
            label.edge not in links or label.kind not in ("prefix", "receipt")
            or label in labels or type(row.value) is not Fraction
        ):
            raise ValueError("invalid or duplicate price")
        labels.add(label)
    receivers = dict(game.problem.recipients)
    total = Fraction()
    for i, world in enumerate(game.problem.worlds):
        incident = tuple(
            row for row in proof.prices if i in (row.label.edge.left, row.label.edge.right)
        )
        best = None
        for step, slots in enumerate(product(*[(-1, *a.slots) for a in world.actions])):
            if step >= budget:
                raise ReceiptCutoff("independent local check exhausted")
            if any(slots.count(j) > cap for j, cap in enumerate(world.capacities)):
                continue
            plan = tuple(sorted(
                (a.name, t) for a, t in zip(world.actions, slots, strict=True) if t >= 0
            ))
            trace = tuple(sorted(
                (t, receivers[a], a) for a, t in plan if receivers[a] in game.observer.receivers
            ))
            success = -1 not in slots
            if game.observer.announce_failure and not success:
                trace += ((len(world.capacities), "", "failure"),)
            value = proof.weights[i] * success
            for row in incident:
                edge = row.label.edge
                token = (trace if row.label.kind == "receipt" else
                         tuple(entry for entry in plan if entry[1] < edge.depth))
                if token == row.label.token:
                    value += row.value if i == edge.left else -row.value
            best = value if best is None else max(best, value)
        if best is None:
            raise ValueError("no legal local plans")
        total += best
    return total
