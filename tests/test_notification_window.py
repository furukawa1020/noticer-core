from noticer_core.notification_run import run
from noticer_core.notification_trials import TRIALS


def test_public_window_does_not_emit_before_declared_boundary(tmp_path):
    trial = next(t for t in TRIALS if t.name == "unconfirmed-store")
    early = run(trial, "public-window", 0, tmp_path / "early")
    late = run(trial, "public-window", 1, tmp_path / "late")
    assert early == late
    assert early[0].events == ((3, 202), (4, 202), (5, 200))
    assert early[0].delivered == 3
