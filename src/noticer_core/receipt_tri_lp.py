"""Construct exact balance and deadline constraints from a finite catalog."""

from dataclasses import dataclass

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_tri_edges import Hyperedge

MAX_COLUMNS = 256
MAX_TRACE_LABELS = 48


@dataclass(frozen=True)
class Program:
    rows: tuple[tuple[int, ...], ...]
    rhs: tuple[int, ...]
    labels: tuple[Trace, ...]


def make_program(edges: tuple[Hyperedge, ...]) -> Program:
    """Variables are guarantee z, seed masses; equality uses opposing inequalities."""
    labels = tuple(sorted({trace for edge in edges for trace in edge.traces}))
    if len(edges) + 1 > MAX_COLUMNS or len(labels) > MAX_TRACE_LABELS:
        raise ReceiptCutoff("exact tableau exceeds the declared shape")
    rows = [(1, *(-int(bool(edge.mask & (1 << i))) for edge in edges)) for i in range(3)]
    for i in (1, 2):
        for label in labels:
            diff = tuple(int(edge.traces[i] == label) - int(edge.traces[0] == label)
                         for edge in edges)
            rows.extend(((0, *diff), (0, *(-value for value in diff))))
    rows.append((0, *(1 for _ in edges)))
    return Program(tuple(rows), (0,) * (len(rows) - 1) + (1,), labels)
