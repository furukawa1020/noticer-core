from noticer_core.notification_run import run
from noticer_core.notification_trials import TRIALS


def test_immediate_uses_private_readiness_even_when_both_worlds_deliver(tmp_path):
    trial = next(t for t in TRIALS if t.name == "healthy")
    early = run(trial, "immediate", 0, tmp_path / "early")
    late = run(trial, "immediate", 1, tmp_path / "late")
    assert tuple(lane.delivered for lane in early) == (1, 1)
    assert tuple(lane.delivered for lane in late) == (3, 3)
    assert early[0].events == ((1, 201),) and late[0].events == ((3, 201),)
