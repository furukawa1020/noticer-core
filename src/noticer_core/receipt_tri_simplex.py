"""Rational primal simplex with a feasible zero point and Bland tie rules."""

from dataclasses import dataclass
from fractions import Fraction

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_tri_lp import Program

MAX_PIVOTS = 1_024


@dataclass(frozen=True)
class TableauAnswer:
    value: Fraction
    primary: tuple[Fraction, ...]
    dual: tuple[Fraction, ...]


def optimize(program: Program, pivots: int) -> TableauAnswer:
    """Maximize variable zero; return dual prices of original constraints."""
    if type(pivots) is not int or not 0 < pivots <= MAX_PIVOTS:
        raise ValueError("invalid pivot budget")
    m, n = len(program.rows), len(program.rows[0])
    rows = [
        [Fraction(x) for x in vector]
        + [Fraction(i == j) for j in range(m)] + [Fraction(program.rhs[i])]
        for i, vector in enumerate(program.rows)
    ]
    basic = list(range(n, n + m))
    objective = [Fraction(-1)] + [Fraction()] * (n + m)
    for used in range(pivots + 1):
        column = next((i for i, value in enumerate(objective[:-1]) if value < 0), None)
        if column is None:
            values = dict(zip(basic, (row[-1] for row in rows), strict=True))
            return TableauAnswer(objective[-1],
                                 tuple(values.get(i, Fraction()) for i in range(n)),
                                 tuple(objective[n:-1]))
        if used == pivots:
            raise ReceiptCutoff("pivot budget exhausted")
        candidates = [i for i, row in enumerate(rows) if row[column] > 0]
        if not candidates:
            raise ValueError("unbounded program")
        leave = min(candidates, key=lambda i: (rows[i][-1] / rows[i][column], basic[i]))
        pivot = rows[leave][column]
        rows[leave] = selected = [value / pivot for value in rows[leave]]
        basic[leave] = column
        for i, row in enumerate(rows):
            if i != leave and row[column]:
                multiplier = row[column]
                rows[i] = [a - multiplier * b for a, b in zip(row, selected, strict=True)]
        multiplier = objective[column]
        objective = [a - multiplier * b for a, b in zip(objective, selected, strict=True)]
    raise AssertionError("simplex failed to terminate")
