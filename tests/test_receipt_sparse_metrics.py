from noticer_core.receipt_glue_family import same_receipt
from noticer_core.receipt_sparse_limits import Limits
from noticer_core.receipt_sparse_metrics import metric
from noticer_core.receipt_sparse_solve import solve_sparse


def test_truncated_master_work_does_not_imply_an_optimum():
    result = metric(solve_sparse(same_receipt(4), Limits(rounds=1)))
    assert result["value"] is None and result["status"] == "inconclusive"
    assert result["full_columns"] > result["master_peak_columns"]
    assert result["master_rounds"] == 1
