from collections import defaultdict
from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_policy import compile_policy, replay_policy
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_glue_tree import word
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap


def test_causal_kernel_reconstructs_each_complete_plan_law():
    game = GlueGame(ternary_gap().problem, VISIBLE)
    proof = solve(game).proof
    assert proof is not None
    policy = compile_policy(game, proof.laws)
    for tape, law in zip(game.problem.worlds, proof.laws, strict=True):
        expected: dict = defaultdict(Fraction)
        for plan, mass in law:
            expected[plan] += mass
        assert replay_policy(word(tape), policy) == expected
