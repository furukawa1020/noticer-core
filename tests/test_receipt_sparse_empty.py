from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_sparse_solve import solve_sparse
from noticer_core.shared_slot_contract import SharedSlotCase


def test_zero_actions_have_full_utility_from_the_start():
    world = SharedSlotCase((0,), ())
    game = GlueGame(MultiProblem((world,) * 3, ()), Observer(frozenset()))
    result = solve_sparse(game)
    assert result.proof is not None and result.proof.value == 1
    assert result.rounds == 1
