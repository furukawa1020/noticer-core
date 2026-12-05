from dataclasses import replace

import pytest

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_sparse_fixture import eight_histories
from noticer_core.receipt_support_shape import recognize


def test_types_are_derived_from_readiness_and_not_history_position():
    game = eight_histories(3)
    assert recognize(game).blocked == (0, 1, 2, 3, 0, 1, 2, 3)
    reverse = GlueGame(MultiProblem(game.problem.worlds[::-1], game.problem.recipients),
                       game.observer)
    assert recognize(reverse).blocked == (3, 2, 1, 0, 3, 2, 1, 0)


def test_new_visible_eligibility_in_slot_zero_leaves_the_theorem_scope():
    game = eight_histories(3)
    tape = game.problem.worlds[-1]
    change = replace(tape, actions=(replace(tape.actions[0], slots=(0, 4)), *tape.actions[1:]))
    mutant = GlueGame(MultiProblem((*game.problem.worlds[:-1], change), game.problem.recipients),
                      game.observer)
    with pytest.raises(ValueError):
        recognize(mutant)
