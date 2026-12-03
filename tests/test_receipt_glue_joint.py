from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_counts import counts
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_tri_fixtures import JOINT, ternary_gap
from noticer_core.receipt_tri_solve import solve as direct_solve


def test_coalition_no_longer_needs_an_offline_relaxation_to_verify_zero():
    example = ternary_gap()
    game = GlueGame(example.problem, JOINT)
    assert direct_solve(example, JOINT).status == "inconclusive"
    result = solve(game)
    assert result.proof is not None and result.proof.value == 0
    assert counts(game)["lp_columns"] == 54
