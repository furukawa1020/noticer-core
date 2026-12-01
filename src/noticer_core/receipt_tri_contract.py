"""A finite, synthetic three-history causal receipt model."""

from dataclasses import dataclass

from noticer_core.receipt_multi_contract import MultiProblem


@dataclass(frozen=True)
class TripleGame:
    """One public contract, three private readiness tapes."""

    problem: MultiProblem

    def __post_init__(self) -> None:
        if type(self.problem) is not MultiProblem or len(self.problem.worlds) != 3:
            raise ValueError("expected exactly three histories")
        first = self.problem.worlds[0]
        if len(first.capacities) > 3 or len(first.actions) > 3:
            raise ValueError("expected at most three slots and unit actions")

    @property
    def horizon(self) -> int:
        return len(self.problem.worlds[0].capacities)
