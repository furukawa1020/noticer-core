from dataclasses import replace
from fractions import Fraction

from noticer_core.receipt_online_fixtures import SINGLE, unseen_future
from noticer_core.receipt_online_solve import solve_online, verify_certificate


def test_upper_weight_and_plan_law_can_fail_without_changing_the_reported_label():
    game = unseen_future()
    proof = solve_online(game, SINGLE).certificate
    assert proof is not None
    assert not verify_certificate(game, SINGLE, replace(proof, q=Fraction(1)), 1000)
    assert not verify_certificate(game, SINGLE, replace(proof, law=proof.law[:1]), 1000)
    assert not verify_certificate(game, SINGLE, replace(proof, value=Fraction(1)), 1000)
    assert not verify_certificate(game, SINGLE, replace(proof, witness=()), 1000)
