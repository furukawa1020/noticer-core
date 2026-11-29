from dataclasses import replace
from fractions import Fraction

from noticer_core.receipt_multi_check import verify_certificate
from noticer_core.receipt_multi_fixture import VISIBLE, missing_one
from noticer_core.receipt_multi_solve import solve_multi


def test_achieving_law_cannot_be_paired_with_a_forged_upper_weight_or_dropped_world():
    game = missing_one()
    result = solve_multi(game, VISIBLE)
    cert = result.certificate
    assert cert is not None
    assert verify_certificate(game, VISIBLE, cert, 1000)
    skewed = replace(cert, world_weights=(Fraction(1), Fraction(), Fraction()))
    assert not verify_certificate(game, VISIBLE, skewed, 1000)
    assert not verify_certificate(game, VISIBLE, replace(cert, laws=cert.laws[:2]), 1000)
    no_common_law = replace(cert, laws=(cert.laws[0], cert.laws[1], (((), Fraction(1)),)))
    assert not verify_certificate(game, VISIBLE, no_common_law, 1000)
