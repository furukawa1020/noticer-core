"""Two fixed histories with readiness revealed a slot at a time."""

from dataclasses import dataclass

from noticer_core.receipt_limit_contract import ReceiptProblem


@dataclass(frozen=True)
class OnlineGame:
    """The planner knows the class, not the realized history or its future."""

    instance: ReceiptProblem

    def __post_init__(self) -> None:
        if type(self.instance) is not ReceiptProblem:
            raise ValueError("expected a two-history game")
        tape = self.instance.worlds[0]
        if len(tape.capacities) > 3 or len(tape.actions) > 3:
            raise ValueError("online model allows at most three slots and actions")

    @property
    def horizon(self) -> int:
        """Common public number of slots."""
        return len(self.instance.worlds[0].capacities)
