from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_multi_fixture import VISIBLE, missing_one


def test_three_kinds_of_exhaustion_do_not_emit_certificates():
    game = GlueGame(missing_one(3), VISIBLE)
    for arg in ({"work": 1}, {"check": 1}, {"pivots": 1}):
        answer = solve(game, **arg)
        assert answer.status == "inconclusive" and answer.proof is None
    assert solve(game, work=0).status == "invalid"
