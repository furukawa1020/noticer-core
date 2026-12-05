from noticer_core.receipt_support_cases import fixture
from noticer_core.receipt_support_construct import construct
from noticer_core.receipt_support_restrict import subset_attained


def test_all_maximal_weaker_sets_have_perfect_replayable_laws():
    for view in ("visible", "joint"):
        game = fixture("eight-3", view)
        proof = construct(game)
        assert len(proof.weaker) == 4
        assert all(subset_attained(game, w.indices, w.laws) == 1 for w in proof.weaker)
