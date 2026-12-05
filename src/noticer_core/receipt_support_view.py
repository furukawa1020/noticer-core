"""Separate the passive hidden-recipient view from the visible recipient."""

from noticer_core.receipt_limit_observer import Observer


def sees_hidden(observer: Observer) -> bool:
    """Failure notification does not itself expose the hidden send order."""
    if not observer.receivers <= {"visible", "shadow"}:
        raise ValueError("unknown observer in blocker family")
    return "shadow" in observer.receivers
