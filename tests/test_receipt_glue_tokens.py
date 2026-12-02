from noticer_core.receipt_glue_tokens import truncate


def test_waits_do_not_erase_the_slot_of_an_earlier_action():
    plan = (("a", 2), ("b", 0), ("c", 1))
    assert truncate(plan, 0) == ()
    assert truncate(plan, 2) == (("b", 0), ("c", 1))
