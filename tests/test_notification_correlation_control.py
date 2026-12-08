from fractions import Fraction

from noticer_core.notification_correlation_control import correlation_control
from noticer_core.notification_distribution import tv


def test_exact_tvd_weights_repeated_branches():
    assert tv(["a", "a", "b"], ["a", "b"]) == Fraction(1, 6)


def test_joint_observer_detects_intentional_correlation_only_control(tmp_path):
    report = correlation_control(tmp_path)
    assert (report["primary_tv"], report["secondary_tv"], report["joint_tv"]) == ("0", "0", "1")
    assert len(report["branches"]) == 2
    assert all(len(world) == 2 for world in report["branches"])
