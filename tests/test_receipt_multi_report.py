from noticer_core.receipt_multi_report import build_report


def test_report_keeps_full_distribution_gaps_and_controls():
    report = build_report()
    assert build_report() == report
    assert report["empirical"] is False
    assert report["hierarchy"]["missing_support"]["5"] == {"full": "0", "all_proper": "1"}
    assert report["hierarchy"]["shared_support"]["5"]["full"] == "4/5"
    assert report["observer"] == {
        "none": "1", "visible": "2/3", "joint": "0", "report_failure": "0",
    }
    assert report["controls"] == {
        "cutoff": "inconclusive", "invalid": "invalid", "unreachable": "0"
    }
