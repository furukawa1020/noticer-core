from fractions import Fraction

from noticer_core.receipt_limit_fixtures import crossed_recipients
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.receipt_online_graph import trace_graph
from noticer_core.receipt_online_potential import potentials
from noticer_core.receipt_online_upper import verify_upper


def test_independent_check_rejects_missing_vertex_and_forged_bound():
    game = OnlineGame(crossed_recipients())
    observer = Observer(frozenset({"receiver-a"}))
    q, one = Fraction(1, 2), Fraction(1)
    labels = potentials(trace_graph(game, observer, limit=1000), q, one)
    assert verify_upper(game, observer, q, one, labels, seedwise=False, budget=1000)
    assert not verify_upper(game, observer, q, one, labels[:1], seedwise=False, budget=1000)
    assert not verify_upper(game, observer, q, Fraction(), labels, seedwise=False, budget=1000)
