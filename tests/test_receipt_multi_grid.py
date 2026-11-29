from noticer_core.receipt_multi_grid import compare_grid


def test_fixed_grid_retains_every_pair_comparison():
    result = compare_grid()
    assert result["cases"] == result["overestimates"] + result["ties"] == 35
    assert sum(result["full_value_histogram"].values()) == 35
    assert result["all_pairs_one_but_full_lower"] > 0
