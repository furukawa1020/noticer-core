from noticer_core.receipt_glue_report import build_report


def test_coalition_status_is_kept_separate_for_each_solver():
    result = build_report()
    assert result["cases"]["joint"]["value"] == "0"
    assert result["tuple_joint_status"] == "inconclusive"
    assert result["cases"]["four"]["proper_subset_min"] == "1"
    assert result["empirical"] is False
