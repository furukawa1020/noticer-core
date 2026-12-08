"""Controls for a bounded, loopback-only notification experiment."""

from dataclasses import dataclass
from typing import Literal

Receiver = Literal["primary", "secondary"]
Fault = Literal["unavailable", "no-confirmation"]
RECEIVERS: tuple[Receiver, ...] = ("primary", "secondary")
NOTICE = b'{"notification":"approved-reminder"}'
OPEN_SLOT = 1
READY_BY = 3
DEADLINE = 5


@dataclass(frozen=True)
class FaultAt:
    receiver: Receiver
    slot: int
    effect: Fault


@dataclass(frozen=True)
class Trial:
    name: str
    readiness: tuple[int, int]
    faults: tuple[FaultAt, ...] = ()

    def __post_init__(self) -> None:
        if (
            type(self.name) is not str or not self.name or type(self.readiness) is not tuple
            or len(self.readiness) != 2
            or any(type(r) is not int or not OPEN_SLOT <= r <= READY_BY for r in self.readiness)
            or self.readiness[0] >= self.readiness[1]
        ):
            raise ValueError("expected distinct registered readiness slots")
        if type(self.faults) is not tuple or any(
            type(f) is not FaultAt or f.receiver not in RECEIVERS
            or type(f.slot) is not int or not OPEN_SLOT <= f.slot <= DEADLINE
            or f.effect not in ("unavailable", "no-confirmation") for f in self.faults
        ):
            raise ValueError("invalid public fault tape")
        if len({(f.receiver, f.slot) for f in self.faults}) != len(self.faults):
            raise ValueError("duplicate fault slot")
