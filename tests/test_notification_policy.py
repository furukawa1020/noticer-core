from noticer_core.notification_policy import POLICIES, first_slot


def test_registered_comparators_include_all_eligible_fixed_starts():
    assert [first_slot(p, 1) for p in POLICIES] == [1, 5, 4, 3, 3]
    assert [first_slot(p, 3) for p in POLICIES] == [3, 5, 4, 3, 3]
