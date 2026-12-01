from fractions import Fraction

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap
from noticer_core.receipt_tri_solve import solve, verify_proof


def test_a_distribution_witness_cannot_be_reused_under_stricter_visibility():
    case = ternary_gap()
    proof = solve(case, VISIBLE).proof
    assert proof is not None and proof.value == Fraction(3, 4)
    assert not verify_proof(case, VISIBLE, proof, seedwise=True)
    assert not verify_proof(case, Observer(VISIBLE.receivers, True), proof)
