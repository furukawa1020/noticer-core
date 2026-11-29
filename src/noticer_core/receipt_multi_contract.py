"""Bounded multihistory shared-release input."""

from dataclasses import dataclass

from noticer_core.receipt_limit_contract import ReceiptProblem
from noticer_core.shared_slot_contract import SharedSlotCase

MAX_HISTORIES = 8


@dataclass(frozen=True)
class MultiProblem:
    """All modeled histories have identical public commitments."""

    worlds: tuple[SharedSlotCase, ...]
    recipients: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        if type(self.worlds) is not tuple or not 2 <= len(self.worlds) <= MAX_HISTORIES:
            raise ValueError("invalid number of modeled histories")
        for world in self.worlds:
            ReceiptProblem((self.worlds[0], world), self.recipients)
