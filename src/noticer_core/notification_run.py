"""Drive actual HTTP requests against a pair of independent local receivers."""

from contextlib import ExitStack
from dataclasses import dataclass
from http.client import HTTPConnection
from pathlib import Path

from noticer_core.notification_contract import DEADLINE, NOTICE, RECEIVERS, Receiver, Trial
from noticer_core.notification_policy import first_slot
from noticer_core.notification_receiver import RESPONSES, receiver
from noticer_core.notification_store import delivered_at

CONFIRMED = (200, 201)


@dataclass(frozen=True)
class Lane:
    receiver: Receiver
    events: tuple[tuple[int, int], ...]
    delivered: int | None
    application_bytes: int


def exchange(port: int) -> tuple[int, int]:
    client = HTTPConnection("127.0.0.1", port=port, timeout=3)
    try:
        client.request("POST", "/notification", NOTICE, {"Content-Type": "application/json"})
        response = client.getresponse()
        body = response.read(257)
        if response.status not in RESPONSES or body != RESPONSES[response.status]:
            raise RuntimeError("local experiment delivered an unexpected HTTP response")
        return response.status, len(NOTICE) + len(body)
    finally:
        client.close()


def run(trial: Trial, policy: str, world: int, directory: Path) -> tuple[Lane, ...]:
    """Record what each service actually received, not the gateway's intention."""
    if type(world) is not int or not 0 <= world < len(trial.readiness):
        raise ValueError("unknown readiness world")
    start = first_slot(policy, trial.readiness[world])
    directory.mkdir(parents=True, exist_ok=False)
    saved = []
    with ExitStack() as stack:
        states = {name: stack.enter_context(receiver(
            directory / f"{name}.sqlite",
            {f.slot: f.effect for f in trial.faults if f.receiver == name},
        )) for name in RECEIVERS}
        for name in RECEIVERS:
            state = states[name]
            application_bytes = 0
            for slot in range(start, DEADLINE + 1):
                state.slot = slot
                status, amount = exchange(state.port)
                application_bytes += amount
                if status in CONFIRMED:
                    break
            saved.append(Lane(
                name, tuple(state.observed), delivered_at(directory / f"{name}.sqlite"),
                application_bytes,
            ))
    return tuple(saved)
