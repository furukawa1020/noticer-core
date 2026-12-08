"""Summarize registered HTTP records without relying on the sender's clocks."""

from itertools import zip_longest
from typing import Any

from noticer_core.notification_contract import DEADLINE, NOTICE, RECEIVERS
from noticer_core.notification_policy import POLICIES, first_slot
from noticer_core.notification_receiver import RESPONSES
from noticer_core.notification_trials import TRIALS

SCHEMA = "local-notification-conformance.v1"


def first_difference(left: list, right: list) -> dict[str, Any] | None:
    """Return the unequal observation after the shortest equal prefix."""
    for index, (a, b) in enumerate(zip_longest(left, right)):
        if a != b:
            return {"index": index, "slot": min(event[0] for event in (a, b) if event),
                    "left": a, "right": b}
    return None


def summarize(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Re-derive counts from resubmitted records and enforce the registered grid."""
    registered = [(policy, trial) for policy in POLICIES for trial in TRIALS]
    if type(records) is not list or len(records) != len(registered):
        raise ValueError("incomplete experiment grid")
    totals = {p: {"equal_joint_pairs": 0, "equal_primary_pairs": 0,
                  "equal_secondary_pairs": 0, "complete_worlds": 0,
                  "confirmed_lanes": 0, "request_response_body_bytes": 0,
                  "delivery_slot_sum": 0, "delivered_lanes": 0} for p in POLICIES}
    indexed = {}
    differences = []
    for row, (policy, trial) in zip(records, registered, strict=True):
        if row.keys() != {"policy", "trial", "worlds"} or (row["policy"], row["trial"]) != (
            policy, trial.name,
        ):
            raise ValueError("unexpected experiment row")
        worlds = row["worlds"]
        if type(worlds) is not list or len(worlds) != 2:
            raise ValueError("paired observations are required")
        indexed[policy, trial.name] = worlds
        counts = totals[policy]
        for world, readiness in zip(worlds, trial.readiness, strict=True):
            if type(world) is not list or len(world) != len(RECEIVERS):
                raise ValueError("missing receiver lane")
            completed = True
            for lane, name in zip(world, RECEIVERS, strict=True):
                if lane.keys() != {"receiver", "events", "delivered", "application_bytes"}:
                    raise ValueError("unexpected receiver record")
                if lane["receiver"] != name or type(lane["events"]) is not list:
                    raise ValueError("invalid observation lane")
                faults = {f.slot: f.effect for f in trial.faults if f.receiver == name}
                start = first_slot(policy, readiness)
                confirmed = False
                committed = None
                nbytes = 0
                visited = 0
                for event in lane["events"]:
                    slot = start + visited
                    if confirmed or slot > DEADLINE:
                        raise ValueError("attempt beyond stopping condition")
                    effect = faults.get(slot)
                    status = (503 if effect == "unavailable" else
                              202 if effect == "no-confirmation" else
                              201 if committed is None else 200)
                    if (
                        type(event) is not list or any(type(item) is not int for item in event)
                        or event != [slot, status]
                    ):
                        raise ValueError("unexpected registered HTTP event")
                    if status != 503 and committed is None:
                        committed = slot
                    confirmed = status in (200, 201)
                    nbytes += len(NOTICE) + len(RESPONSES[status])
                    visited += 1
                if not confirmed and start + visited != DEADLINE + 1:
                    raise ValueError("attempts stopped before the deadline")
                if (
                    (lane["delivered"] is not None and type(lane["delivered"]) is not int)
                    or type(lane["application_bytes"]) is not int
                    or lane["delivered"] != committed or lane["application_bytes"] != nbytes
                ):
                    raise ValueError("stored delivery or body byte accounting disagrees")
                completed &= committed is not None
                counts["confirmed_lanes"] += confirmed
                counts["request_response_body_bytes"] += nbytes
                if committed is not None:
                    counts["delivery_slot_sum"] += committed
                    counts["delivered_lanes"] += 1
            counts["complete_worlds"] += completed
        same = []
        for left, right in zip(*worlds, strict=True):
            witness = first_difference(left["events"], right["events"])
            same.append(witness is None)
            if witness is not None:
                differences.append({
                    "policy": policy, "trial": trial.name, "receiver": left["receiver"], **witness,
                })
        counts["equal_primary_pairs"] += same[0]
        counts["equal_secondary_pairs"] += same[1]
        counts["equal_joint_pairs"] += all(same)
    ties = [
        p for p in POLICIES if p.startswith("reserve-")
        and all(indexed[p, t.name] == indexed["public-window", t.name] for t in TRIALS)
    ]
    return {
        "pairs_per_policy": len(TRIALS), "worlds_per_policy": 2 * len(TRIALS),
        "policies": totals, "first_differences": differences, "identical_reserve_baselines": ties,
    }
