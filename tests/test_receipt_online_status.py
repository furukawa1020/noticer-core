from noticer_core.receipt_limit_fixtures import crossed_recipients
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.receipt_online_solve import solve_online


def test_each_incomplete_stage_stays_inconclusive():
    game = OnlineGame(crossed_recipients())
    observer = Observer(frozenset({"receiver-a"}))
    for bounds in ({"pairs": 1}, {"cycles": 1}, {"check": 1}):
        result = solve_online(game, observer, **bounds)
        assert result.status == "inconclusive" and result.certificate is None
    assert solve_online(game, observer, pairs=0).status == "invalid"
