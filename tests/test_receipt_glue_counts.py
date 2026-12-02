from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_counts import counts
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap


def test_raw_product_and_linear_scan_are_different_quantities():
    data = counts(GlueGame(ternary_gap().problem, VISIBLE))
    assert data["raw_product"] == 5508
    assert data["links"] == 2
    assert data["lp_columns"] <= 1 + data["local_scan"] < data["raw_product"]
