"""Exact local-plan LP, with two pushforward equalities per link."""

from dataclasses import dataclass

from noticer_core.receipt_glue_tokens import LocalPlan, truncate
from noticer_core.receipt_glue_tree import Link
from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_limit_schedule import Schedule
from noticer_core.receipt_tri_lp import Program

MAX_COLUMNS = 256
MAX_ROWS = 224


@dataclass(frozen=True)
class ConstraintLabel:
    edge: Link
    kind: str
    token: Schedule | Trace


def program_for(
    choices: tuple[tuple[LocalPlan, ...], ...], links: tuple[Link, ...]
) -> tuple[Program, tuple[ConstraintLabel, ...]]:
    """Mass is normalized at world zero; prefix equalities fix the other totals."""
    terms = tuple((i, p) for i, group in enumerate(choices) for p in group)
    if len(terms) + 1 > MAX_COLUMNS:
        raise ReceiptCutoff("local LP exceeds the column bound")
    rows = [(1, *(-int(i == j and p.success) for i, p in terms))
            for j in range(len(choices))]
    labels = []
    for edge in links:
        neighbors = (*choices[edge.left], *choices[edge.right])
        for kind, tokens in (
            ("prefix", {truncate(p.schedule, edge.depth) for p in neighbors}),
            ("receipt", {p.trace for p in neighbors}),
        ):
            for token in sorted(tokens):
                delta = tuple(
                    (int(i == edge.right) - int(i == edge.left))
                    * int((p.trace if kind == "receipt" else truncate(p.schedule, edge.depth))
                          == token)
                    for i, p in terms
                )
                rows.extend(((0, *delta), (0, *(-x for x in delta))))
                labels.append(ConstraintLabel(edge, kind, token))
                if len(rows) + 1 > MAX_ROWS:
                    raise ReceiptCutoff("local LP exceeds the row bound")
    rows.append((0, *(int(i == 0) for i, _ in terms)))
    return Program(tuple(rows), (0,) * (len(rows) - 1) + (1,), ()), tuple(labels)
