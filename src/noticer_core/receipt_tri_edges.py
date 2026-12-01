"""Separate observer events from the deadline success bit."""

from dataclasses import dataclass

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_multi_projection import project_plan
from noticer_core.receipt_tri_causality import Plans
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.receipt_tri_enumerate import path_tuples
from noticer_core.slot_mix_masks import maximal_masks


@dataclass(frozen=True)
class Hyperedge:
    """One deterministic choice, its three traces and utility bits."""

    traces: tuple[Trace, Trace, Trace]
    mask: int
    plans: Plans


def make_edge(game: TripleGame, observer: Observer, plans: Plans) -> Hyperedge:
    """Project the plan tuple independently in every history."""
    rows = tuple(project_plan(game.problem, observer, i, plan) for i, plan in enumerate(plans))
    return Hyperedge(tuple(row[0] for row in rows),
                     sum(1 << i for i, row in enumerate(rows) if row[1]), plans)


def edges_for(game: TripleGame, observer: Observer, budget: int) -> tuple[Hyperedge, ...]:
    """Retain one representative of each non-dominated utility at fixed traces."""
    catalog: dict[tuple[Trace, ...], dict[int, Hyperedge]] = {}
    for plans in path_tuples(game, budget):
        edge = make_edge(game, observer, plans)
        catalog.setdefault(edge.traces, {}).setdefault(edge.mask, edge)
    return tuple(bucket[mask] for bucket in catalog.values() for mask in maximal_masks(bucket))
