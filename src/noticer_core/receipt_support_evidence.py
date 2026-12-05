"""Minimal upper support evidence with complementary attainable witnesses."""

from dataclasses import dataclass
from fractions import Fraction

from noticer_core.receipt_limit_distribution import PlanLaw


@dataclass(frozen=True)
class OmissionWitness:
    indices: tuple[int, ...]
    laws: tuple[PlanLaw, ...]


@dataclass(frozen=True)
class SupportEvidence:
    value: Fraction
    laws: tuple[PlanLaw, ...]
    cores: tuple[tuple[int, ...], ...]
    weaker: tuple[OmissionWitness, ...]
