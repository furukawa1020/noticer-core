from dataclasses import replace
from fractions import Fraction

from noticer_core.receipt_support_cases import fixture
from noticer_core.receipt_support_construct import construct
from noticer_core.receipt_support_verify import verify_support


def test_checker_rejects_missing_cores_gaps_and_wrong_values():
    game = fixture("eight-3", "visible")
    proof = construct(game)
    assert verify_support(game, proof)
    assert not verify_support(game, replace(proof, cores=proof.cores[1:]))
    assert not verify_support(game, replace(proof, weaker=proof.weaker[1:]))
    assert not verify_support(game, replace(proof, value=Fraction(2, 3)))
    assert not verify_support(game, replace(proof, laws=proof.laws[1:]))
    assert not verify_support(fixture("eight-3", "joint"), proof)


def test_nonminimal_core_is_rejected_even_when_it_bounds_the_value():
    game = fixture("eight-3", "visible")
    proof = construct(game)
    extra = (*proof.cores[0], 7)
    assert not verify_support(game, replace(proof, cores=(*proof.cores, extra)))
