"""Enumerate simple cycles of the finite observer-trace graph."""

from collections.abc import Iterator

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_online_outcome import Edge

MAX_CYCLE_WORK = 120_000
Cycle = tuple[Edge, ...]


def simple_cycles(edges: tuple[Edge, ...], limit: int) -> Iterator[Cycle]:
    """Each cycle starts at its smallest vertex; silence gives a self-loop."""
    if type(limit) is not int or not 0 < limit <= MAX_CYCLE_WORK:
        raise ValueError("invalid cycle budget")
    vertices = tuple(sorted({e.left for e in edges} | {e.right for e in edges}))
    rank = {vertex: i for i, vertex in enumerate(vertices)}
    outgoing: dict[Trace, list[Edge]] = {v: [] for v in vertices}
    reverse: dict[Trace, set[Trace]] = {v: set() for v in vertices}
    for edge in edges:
        outgoing[edge.left].append(edge)
        reverse[edge.right].add(edge.left)
    work = 0

    def visit(start: Trace, at: Trace, seen: set[Trace], path: Cycle) -> Iterator[Cycle]:
        nonlocal work
        for edge in outgoing[at]:
            work += 1
            if work > limit:
                raise ReceiptCutoff("cycle budget exhausted")
            nxt = edge.right
            if nxt == start:
                yield (*path, edge)
            elif nxt in closing and nxt not in seen:
                yield from visit(start, nxt, seen | {nxt}, (*path, edge))

    for start in vertices:
        closing = {start}
        pending = [start]
        while pending:
            for prev in reverse[pending.pop()]:
                if rank[prev] >= rank[start] and prev not in closing:
                    closing.add(prev)
                    pending.append(prev)
        yield from visit(start, start, {start}, ())
