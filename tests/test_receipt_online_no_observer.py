from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_online_baseline import unrestricted_value
from noticer_core.receipt_online_fixtures import swapped_traces, unseen_future
from noticer_core.receipt_online_solve import solve_online


def test_empty_observation_recovers_same_causal_delivery_optimum():
    for game in (swapped_traces(), unseen_future()):
        cert = solve_online(game, Observer(frozenset())).certificate
        assert cert is not None and cert.value == unrestricted_value(game)
