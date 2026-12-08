"""Run the predeclared matrix against two real loopback HTTP endpoints."""

from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from noticer_core.notification_metrics import SCHEMA, summarize
from noticer_core.notification_policy import POLICIES
from noticer_core.notification_run import run
from noticer_core.notification_trials import TRIALS


def study() -> dict[str, Any]:
    records = []
    with TemporaryDirectory(prefix="noticer-loopback-") as scratch:
        root = Path(scratch)
        for policy in POLICIES:
            for trial in TRIALS:
                worlds = []
                for world in range(2):
                    lanes = run(trial, policy, world, root / f"{policy}-{trial.name}-{world}")
                    rows = []
                    for lane in lanes:
                        row = asdict(lane)
                        row["events"] = [list(event) for event in lane.events]
                        rows.append(row)
                    worlds.append(rows)
                records.append({"policy": policy, "trial": trial.name, "worlds": worlds})
    return {"schema": SCHEMA, "synthetic_inputs": True,
            "observation_unit": "logical-slot", "records": records, "summary": summarize(records)}
