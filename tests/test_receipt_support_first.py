from noticer_core.receipt_multi_projection import project_plan
from noticer_core.receipt_sparse_fixture import eight_histories
from noticer_core.receipt_support_first import local_plan
from noticer_core.receipt_support_shape import recognize


def test_all_32_local_branches_preserve_visible_receipt():
    game = eight_histories(3)
    shape = recognize(game)
    for i, blocked in enumerate(shape.blocked):
        for first in range(4):
            trace, ok = project_plan(game.problem, game.observer, i,
                                     local_plan(shape, blocked, first))
            assert trace == ((4, "visible", "a"),)
            assert ok == (first != blocked)
