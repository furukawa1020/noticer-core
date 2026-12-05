from noticer_core.receipt_support_cases import fixture
from noticer_core.receipt_support_report import describe


def test_report_keeps_upper_minimality_and_full_value_distinct():
    row, proof = describe(fixture("three", "visible"), details=True)
    assert row["status"] == "verified"
    assert row["value"] == str(proof.value) == "2/3"
    assert row["minimum_size"] == 3
    assert row["subset_count"] == len(row["rows"]) == 7
    assert len(row["minimal_cores"]) == 1
