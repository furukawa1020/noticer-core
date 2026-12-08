"""Registered paired runs; the public tape is shared across readiness worlds."""

from noticer_core.notification_contract import FaultAt, Trial

TRIALS = (
    Trial("healthy", (1, 3)),
    Trial("early-unavailable", (1, 3), (FaultAt("primary", 1, "unavailable"),)),
    Trial("end-unavailable", (2, 3), (FaultAt("primary", 5, "unavailable"),)),
    Trial("late-pressure", (1, 3), (
        FaultAt("primary", 4, "unavailable"), FaultAt("primary", 5, "unavailable"),
    )),
    Trial("unconfirmed-store", (1, 3), (
        FaultAt("primary", 3, "no-confirmation"), FaultAt("primary", 4, "no-confirmation"),
    )),
    Trial("asymmetric-recovery", (2, 3), (
        FaultAt("primary", 3, "unavailable"), FaultAt("secondary", 3, "no-confirmation"),
        FaultAt("secondary", 5, "unavailable"),
    )),
)
