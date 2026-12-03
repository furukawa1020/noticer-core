from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.shared_slot_contract import SharedSlotCase


def test_silence_has_full_utility_if_nothing_is_due():
    world = SharedSlotCase((0,), ())
    game = GlueGame(MultiProblem((world,) * 4, ()), Observer(frozenset()))
    proof = solve(game).proof
    assert proof is not None and proof.value == 1
