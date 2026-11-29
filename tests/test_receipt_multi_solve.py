from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_solve import solve_multi
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_cutoffs_do_not_keep_candidate_certificates():
    tape = SharedSlotCase((1,), (SharedAction("a", 0, (0,)),))
    game = MultiProblem((tape,) * 3, (("a", "one"),))
    observer = Observer(frozenset({"one"}))
    for bound in ({"work": 1}, {"check_work": 1}):
        result = solve_multi(game, observer, **bound)
        assert result.status == "inconclusive" and result.certificate is None
    assert solve_multi(game, observer, pivots=0).status == "invalid"
