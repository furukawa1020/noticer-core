from noticer_core.notification_run import run
from noticer_core.notification_trials import TRIALS


def test_equal_trace_at_deadline_is_not_successful_delivery(tmp_path):
    trial = next(t for t in TRIALS if t.name == "end-unavailable")
    early = run(trial, "reserve-0", 0, tmp_path / "early")
    late = run(trial, "reserve-0", 1, tmp_path / "late")
    assert early == late
    assert early[0].events == ((5, 503),) and early[0].delivered is None
    assert early[1].delivered == 5
