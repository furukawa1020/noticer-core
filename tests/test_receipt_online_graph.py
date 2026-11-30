from noticer_core.receipt_limit_fixtures import crossed_recipients
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.receipt_online_graph import trace_graph


def test_edges_preserve_both_endpoint_order_and_success_flags():
    game = OnlineGame(crossed_recipients())
    graph = trace_graph(game, Observer(frozenset({"receiver-a"})), limit=1000)
    signatures = {(edge.left, edge.right, edge.successes) for edge in graph}
    assert len(signatures) == len(graph)
    assert any(edge.left != edge.right for edge in graph)
