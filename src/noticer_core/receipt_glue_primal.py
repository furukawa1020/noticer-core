"""Restore local law support from the exact simplex solution."""

from fractions import Fraction

from noticer_core.receipt_glue_tokens import LocalPlan
from noticer_core.receipt_limit_distribution import PlanLaw
from noticer_core.receipt_tri_simplex import TableauAnswer


def local_laws(
    choices: tuple[tuple[LocalPlan, ...], ...], answer: TableauAnswer,
) -> tuple[PlanLaw, ...]:
    """Complete any unused mass with the same silent plan in every world."""
    weights = iter(answer.primary[1:])
    result = []
    for group in choices:
        law = [(p.schedule, mass) for p, mass in zip(group, weights, strict=False) if mass]
        missing = Fraction(1) - sum(mass for _, mass in law)
        if missing:
            law.append(((), missing))
        result.append(tuple(law))
    return tuple(result)
