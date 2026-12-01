from noticer_core.receipt_tri_grid import compare_grid


def test_fixed_grid_keeps_all_cases_and_does_not_hide_ties():
    data = compare_grid()
    assert data["cases"] == 84
    assert data["verified"] + data["incomplete"] == 84
    assert data["pair_ties"] + data["pair_overestimates"] == data["verified"]
    assert data["law_gain_over_seedwise"] + data["law_ties_seedwise"] == data["verified"]
    assert data["all_pairs_one_but_full_lower"] >= 1
