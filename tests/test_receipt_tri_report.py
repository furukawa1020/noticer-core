from noticer_core.receipt_tri_report import build_report


def test_keeps_explicit_budget_results_without_inventing_a_number():
    data = build_report()
    assert data["empirical"] is False
    modes = data["fixture"]["modes"]
    assert modes["causal_distribution"] == {"status": "verified", "value": "3/4"}
    assert modes["coalition"] == {"status": "inconclusive", "value": None}
    assert set(data["controls"].values()) == {"inconclusive", "invalid"}
