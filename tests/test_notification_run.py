from noticer_core.notification_run import run
from noticer_core.notification_trials import TRIALS


def test_strong_comparator_ties_and_late_sending_can_miss(tmp_path):
    case = next(t for t in TRIALS if t.name == "late-pressure")
    reference = run(case, "public-window", 0, tmp_path / "ref")
    assert reference == run(case, "reserve-2", 1, tmp_path / "reserve")
    assert [lane.delivered for lane in reference] == [3, 3]
    late = run(case, "reserve-1", 1, tmp_path / "late")
    assert [lane.delivered for lane in late] == [None, 4]
    assert late[0].events == ((4, 503), (5, 503))
