from noticer_core.receipt_support_trace import example


def test_reported_prefix_is_shortest_for_the_selected_complete_traces():
    row = example()
    a, b = row["left_prefix"], row["right_prefix"]
    assert row["first_divergent_slot"] == 1
    assert a[:-1] == b[:-1] == ((0, "shadow", row["first_choice"]),)
    assert a[-1] == (1, "shadow", "b0")
    assert b[-1] == (1, "shadow", "b1")
