from noticer_core.receipt_online_grid import compare_grid


def test_fixed_grid_reports_all_pairs_and_both_comparison_directions():
    result = compare_grid()
    assert result["cases"] == result["verified"] + result["incomplete"] == 136
    assert result["law_gain_over_seedwise"] + result["law_ties_seedwise"] == result["verified"]
    assert result["law_gain_over_seedwise"] > 0
    assert result["offline_overestimates"] > 0
