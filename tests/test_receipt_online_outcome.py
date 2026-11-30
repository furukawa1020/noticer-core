from noticer_core.receipt_limit_fixtures import crossed_recipients
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.receipt_online_outcome import make_edge


def test_success_flags_are_separate_from_the_observer():
    edge = make_edge(
        OnlineGame(crossed_recipients()), Observer(frozenset()),
        ((("a", 0), ("b", 1)), ()),
    )
    assert edge.left == edge.right == () and edge.successes == (True, False)
