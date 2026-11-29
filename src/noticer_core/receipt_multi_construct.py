"""Compute an exact shared trace law and a candidate upper-bound distribution."""

from dataclasses import dataclass
from fractions import Fraction

from noticer_core.receipt_limit_distribution import PlanLaw
from noticer_core.receipt_multi_catalog import TraceChoice
from noticer_core.receipt_multi_masks import frontier
from noticer_core.slot_mix_simplex import pack_fractionally


@dataclass(frozen=True)
class MultiCertificate:
    """Achieving per-world laws and a matching upper-bound world mixture."""

    value: Fraction
    world_weights: tuple[Fraction, ...]
    laws: tuple[PlanLaw, ...]


def from_catalog(
    catalog: tuple[TraceChoice, ...], worlds: int, pivots: int
) -> MultiCertificate:
    """Mix observable trace choices once, then select the legal local plans."""
    choices = frontier(catalog)
    masks = tuple(row.mask for row in choices)
    absent = next((i for i in range(worlds) if not any(mask & (1 << i) for mask in masks)), None)
    if absent is not None:
        witness = choices[0]
        return MultiCertificate(
            Fraction(), tuple(Fraction(i == absent) for i in range(worlds)),
            tuple(((witness.plans[i], Fraction(1)),) for i in range(worlds)),
        )
    packed = pack_fractionally(masks, worlds, pivots)
    lower = tuple(
        tuple(
            (row.plans[i], mass / packed.objective)
            for row, mass in zip(choices, packed.policy_weights, strict=True) if mass
        )
        for i in range(worlds)
    )
    return MultiCertificate(
        1 / packed.objective,
        tuple(value / packed.objective for value in packed.tape_weights), lower,
    )
