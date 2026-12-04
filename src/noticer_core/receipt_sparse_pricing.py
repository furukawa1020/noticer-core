"""Choose a small deterministic batch of strictly improving columns."""

from fractions import Fraction

from noticer_core.receipt_glue_dual import GlueProof
from noticer_core.receipt_glue_tokens import LocalPlan
from noticer_core.receipt_sparse_price import index_prices
from noticer_core.receipt_sparse_seed import ColumnSets


def improving(full: ColumnSets, proof: GlueProof, batch: int) -> ColumnSets:
    """Compare to the normalizing dual bound at history zero and zero elsewhere."""
    answer = []
    for i, (plans, pricing) in enumerate(zip(full, index_prices(proof), strict=True)):
        ceiling = proof.value if i == 0 else Fraction()
        rivals: list[tuple[Fraction, LocalPlan]] = []
        for plan in plans:
            score = pricing.score(plan)
            if score > ceiling:
                rivals.append((score, plan))
        rivals.sort(key=lambda row: (-row[0], row[1].schedule))
        answer.append(tuple(plan for _, plan in rivals[:batch]))
    return tuple(answer)
