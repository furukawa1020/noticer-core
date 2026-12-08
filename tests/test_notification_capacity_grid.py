from noticer_core.notification_capacity_grid import comparison


def test_all_fixed_masks_are_kept_and_retie_against_scarcity():
    report = comparison()
    assert report["total"] == report["scarce_first_matches"] == 49
    assert report["certified_complete"] == 46
    assert report["deadline_first_matches"] < 49
    assert len({(r["primary"], r["secondary"]) for r in report["rows"]}) == 49
