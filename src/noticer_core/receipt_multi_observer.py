"""Typed receiver and failure visibility in the multihistory model."""

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem


def validate_view(problem: MultiProblem, observer: Observer) -> None:
    """Reject undocumented visible roles or non-boolean flags."""
    defined = {recipient for _, recipient in problem.recipients}
    if (
        type(observer) is not Observer or type(observer.receivers) is not frozenset
        or not observer.receivers <= defined or type(observer.announce_failure) is not bool
    ):
        raise ValueError("invalid modeled visibility")
