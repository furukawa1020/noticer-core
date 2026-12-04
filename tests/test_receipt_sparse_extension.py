from dataclasses import replace
from fractions import Fraction

from noticer_core.receipt_sparse_extension import extension_proof
from noticer_core.receipt_sparse_fixture import eight_histories
from noticer_core.receipt_sparse_lift import verify_lift


def test_dense_cutoff_instance_has_a_transfer_certificate():
    proof = extension_proof(3)
    assert proof is not None
    assert proof.upper.value == Fraction(3, 4)
    assert len(proof.laws) == 8
    assert verify_lift(eight_histories(3), proof)


def test_missing_extended_policy_is_not_a_lower_bound():
    proof = extension_proof(3)
    assert proof is not None
    assert not verify_lift(eight_histories(3), replace(proof, laws=proof.laws[:4]))
