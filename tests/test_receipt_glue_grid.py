from noticer_core.receipt_glue_grid import compare_grid


def test_all_registered_cases_have_the_same_value_in_both_formulations():
    assert compare_grid() == {
        "cases": 84, "exact_agreements": 84, "disagreements": 0, "inconclusive": 0,
    }
