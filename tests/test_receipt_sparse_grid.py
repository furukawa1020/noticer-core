from noticer_core.receipt_sparse_grid import compare_grid


def test_grid_does_not_hide_any_case_or_padding():
    row = compare_grid()
    assert row["cases"] == row["agreements"] == 84
    assert row["discrepancies"] == row["incomplete"] == 0
    assert 0 < row["smaller"] <= 84
    cases = row["rows"]
    assert len(cases) == len({case["tape_indices"] for case in cases}) == 84
    assert all(case["all_columns_value"] == case["sparse_value"] for case in cases)
