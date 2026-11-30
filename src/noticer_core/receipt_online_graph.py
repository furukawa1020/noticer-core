"""A finite graph of observation transfers under one random seed."""

from noticer_core.receipt_limit_observer import Observer, check_observer
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.receipt_online_outcome import Edge, make_edge
from noticer_core.receipt_online_pairs import causal_pairs


def trace_graph(game: OnlineGame, observer: Observer, *, limit: int) -> tuple[Edge, ...]:
    """Deduplicate by endpoints and utilities while retaining a replayable witness."""
    check_observer(game.instance, observer)
    edges: dict[tuple, Edge] = {}
    for plans in causal_pairs(game, limit=limit):
        edge = make_edge(game, observer, plans)
        edges.setdefault((edge.left, edge.right, edge.successes), edge)
    return tuple(edges.values())
