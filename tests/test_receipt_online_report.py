from noticer_core.receipt_online_report import build_report


def test_report_preserves_unverified_statuses_and_real_comparator_values():
    report = build_report()
    assert build_report() == report
    assert report["examples"]["foresight"]["distribution"] == "1/2"
    assert report["examples"]["trace_swap"]["distribution"] == "1"
    assert report["examples"]["trace_swap"]["seedwise"] == "1/2"
    assert report["controls"] == {
        "candidate_cutoff": "inconclusive", "cycle_cutoff": "inconclusive",
        "checker_cutoff": "inconclusive", "invalid": "invalid",
    }
