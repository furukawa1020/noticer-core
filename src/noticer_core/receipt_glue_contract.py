"""Reuse the finite multihistory input with explicit observer validation."""

from dataclasses import dataclass

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_observer import validate_view


@dataclass(frozen=True)
class GlueGame:
    """Fixed public contract with exogenous local readiness words."""

    problem: MultiProblem
    observer: Observer

    def __post_init__(self) -> None:
        if type(self.problem) is not MultiProblem:
            raise ValueError("expected a bounded multihistory contract")
        validate_view(self.problem, self.observer)
