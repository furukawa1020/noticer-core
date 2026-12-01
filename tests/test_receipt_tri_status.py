from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.receipt_tri_solve import solve
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_cutoffs_and_invalid_modes_do_not_return_evidence():
    tape = SharedSlotCase((1,), (SharedAction("a", 0, (0,)),))
    game = TripleGame(MultiProblem((tape,) * 3, (("a", "one"),)))
    obs = Observer(frozenset({"one"}))
    for limits in ({"work": 1}, {"check": 1}, {"pivots": 1}):
        result = solve(game, obs, **limits)
        assert result.status == "inconclusive" and result.proof is None
    assert solve(game, obs, seedwise=1).status == "invalid"
