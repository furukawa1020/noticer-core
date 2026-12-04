"""Index the optimizer's signed prices by history and token type."""

from dataclasses import dataclass
from fractions import Fraction

from noticer_core.receipt_glue_dual import GlueProof
from noticer_core.receipt_glue_tokens import LocalPlan, truncate
from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_limit_schedule import Schedule


@dataclass(frozen=True)
class HistoryPrices:
    reward: Fraction
    receipts: dict[Trace, Fraction]
    prefixes: dict[int, dict[Schedule, Fraction]]

    def score(self, plan: LocalPlan) -> Fraction:
        """Adjusted utility plus signed receipt and send-prefix prices."""
        value = self.reward * plan.success + self.receipts.get(plan.trace, Fraction())
        for depth, table in self.prefixes.items():
            value += table.get(truncate(plan.schedule, depth), Fraction())
        return value


def index_prices(proof: GlueProof) -> tuple[HistoryPrices, ...]:
    """Charges on two endpoints have opposite signs."""
    result = tuple(HistoryPrices(weight, {}, {}) for weight in proof.weights)
    for charge in proof.prices:
        label = charge.label
        for i, sign in ((label.edge.left, 1), (label.edge.right, -1)):
            item = result[i]
            table = (
                item.receipts if label.kind == "receipt"
                else item.prefixes.setdefault(label.edge.depth, {})
            )
            table[label.token] = table.get(label.token, Fraction()) + sign * charge.value
    return result
