from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_sparse_fixture import eight_histories


def test_old_full_formulation_still_reports_the_registered_cutoff():
    case = eight_histories(3)
    assert len(set(case.problem.worlds)) == 8
    assert solve(case).status == "inconclusive"
