"""Portable best-response bounds from signed prefix and trace potentials."""

from dataclasses import dataclass
from fractions import Fraction

from noticer_core.receipt_glue_lp import ConstraintLabel
from noticer_core.receipt_limit_distribution import PlanLaw
from noticer_core.receipt_tri_simplex import TableauAnswer


@dataclass(frozen=True)
class Price:
    label: ConstraintLabel
    value: Fraction


@dataclass(frozen=True)
class GlueProof:
    value: Fraction
    laws: tuple[PlanLaw, ...]
    weights: tuple[Fraction, ...]
    prices: tuple[Price, ...]


def extract(
    laws: tuple[PlanLaw, ...], labels: tuple[ConstraintLabel, ...], answer: TableauAnswer
) -> GlueProof:
    """Balance prices cancel under the shared distribution."""
    count = len(laws)
    normalizer = sum(answer.dual[:count])
    if normalizer < 1:
        raise ValueError("invalid normalized dual")
    prices = tuple(
        Price(label, (answer.dual[count + 2 * i] - answer.dual[count + 2 * i + 1]) / normalizer)
        for i, label in enumerate(labels)
        if answer.dual[count + 2 * i] != answer.dual[count + 2 * i + 1]
    )
    return GlueProof(answer.value, laws,
                     tuple(x / normalizer for x in answer.dual[:count]), prices)
