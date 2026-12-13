"""Verify a synthetic notification evidence capsule using only the standard library."""

import argparse
import base64
from hashlib import sha256
from itertools import combinations, product
import json
from pathlib import Path


MAX_CAPSULE = 512 * 1024
MAX_MEMBER = 128 * 1024
POLICIES = ("immediate", "reserve-0", "reserve-1", "reserve-2", "public-window")
TRIALS = (
    "healthy", "early-unavailable", "end-unavailable", "late-pressure",
    "unconfirmed-store", "asymmetric-recovery",
)
CRITERIA = ("observation-agreement", "both-on-time", "joint-pass")
CASES = tuple(product(POLICIES, TRIALS))
SOURCE_ROLES = {
    "report": "delivery-comparison",
    "shared": "shared-reservations",
    "correlation": "synthetic-correlation-control",
}
NAMES = (
    "manifest", *SOURCE_ROLES, "case-index", "paired-report", "pair-audit",
    *("observation/" + "/".join(case) for case in CASES),
)


def require(ok: bool, reason: str) -> None:
    """Treat every mismatch as a non-success verdict."""
    if not ok:
        raise ValueError(reason)


def deduplicate(pairs: list[tuple[str, object]]) -> dict:
    """Reject repeated JSON member names at every depth."""
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON member")
        result[key] = value
    return result


def decode(raw: bytes) -> object:
    """Read a UTF-8 JSON object without accepting duplicate fields or non-finite values."""
    def reject_constant(token: str) -> None:
        raise ValueError(f"non-finite JSON constant: {token}")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=deduplicate,
                      parse_constant=reject_constant)


def fields(row: object, *names: str) -> bool:
    """Match the exact field set."""
    return isinstance(row, dict) and set(row) == set(names)


def digest(raw: bytes) -> str:
    """Return the canonical digest."""
    return sha256(raw).hexdigest()


def unpack(raw: bytes) -> dict[str, bytes]:
    """Decode only the registered names into memory, never onto the filesystem."""
    require(len(raw) <= MAX_CAPSULE, "capsule exceeds byte limit")
    bundle = decode(raw)
    require(fields(bundle, "schema", "synthetic", "entries"), "invalid capsule fields")
    require(bundle["schema"] == "notification-evidence-capsule.v1"
            and bundle["synthetic"] is True, "not a registered synthetic capsule")
    rows = bundle["entries"]
    require(isinstance(rows, list) and len(rows) == len(NAMES), "wrong capsule members")
    found = {}
    for name, row in zip(NAMES, rows):
        require(fields(row, "name", "bytes", "sha256", "base64") and row["name"] == name,
                "unexpected capsule member")
        require(type(row["bytes"]) is int and 1 <= row["bytes"] <= MAX_MEMBER
                and type(row["base64"]) is str, "bad member size or encoding")
        content = base64.b64decode(row["base64"], validate=True)
        require(row["bytes"] == len(content) and row["sha256"] == digest(content)
                and row["base64"] == base64.b64encode(content).decode("ascii"),
                "member digest, size or encoding mismatch")
        found[name] = content
    return found


def project(world: list) -> list:
    """Recompute the public receipt lanes from an original delivery world."""
    require(isinstance(world, list) and len(world) == 2, "wrong receipt lanes")
    output = []
    for role, lane in zip(("primary", "secondary"), world):
        require(lane["receiver"] == role and isinstance(lane["events"], list), "wrong receiver")
        events = lane["events"]
        require(all(isinstance(event, list) and len(event) == 2
                    and all(type(word) is int for word in event) for event in events),
                "malformed receipt")
        delivery = next((slot for slot, status in events if status != 503), None)
        require(delivery == lane["delivered"], "receipt contradicts delivery")
        output.append({"receiver": role, "events": events, "delivered": delivery})
    return output


def read_cases(members: dict[str, bytes]) -> dict[str, tuple[bool, list[bool]]]:
    """Reconstruct observations and outcome flags from the original report."""
    manifest = decode(members["manifest"])
    expected_manifest = {
        "schema": "notification-public-evidence.v1", "synthetic": True,
        "files": [
            {"name": name + ".json", "role": role, "bytes": len(members[name]),
             "sha256": digest(members[name])}
            for name, role in SOURCE_ROLES.items()
        ],
    }
    require(manifest == expected_manifest and manifest["synthetic"] is True, "source manifest mismatch")
    manifest_hash = digest(members["manifest"])
    report = decode(members["report"])
    require(report["schema"] == "local-notification-conformance.v1"
            and report["synthetic_inputs"] is True and report["observation_unit"] == "logical-slot"
            and isinstance(report["records"], list) and len(report["records"]) == len(CASES),
            "invalid original report scope")
    summaries = {}
    index_rows = []
    for (policy, trial), record in zip(CASES, report["records"]):
        key = policy + "/" + trial
        require(record["policy"] == policy and record["trial"] == trial
                and isinstance(record["worlds"], list) and len(record["worlds"]) == 2,
                "invalid original case identity")
        worlds = [project(world) for world in record["worlds"]]
        equal = [lane["events"] for lane in worlds[0]] == [lane["events"] for lane in worlds[1]]
        done = [all(lane["delivered"] is not None for lane in world) for world in worlds]
        source = members["observation/" + key]
        row = decode(source)
        require(row == {
            "source_manifest_sha256": manifest_hash, "schema": "notification-observation-excerpt.v1",
            "synthetic": True, "observation_unit": "logical-slot", "policy": policy, "trial": trial,
            "traces_equal": equal, "complete_worlds": done, "worlds": worlds,
        } and row["synthetic"] is True and row["traces_equal"] is equal
            and all(type(flag) is bool for flag in row["complete_worlds"]), "case excerpt mismatch")
        index_rows.append({"case": key, "bytes": len(source), "sha256": digest(source),
                           "equal": equal, "done": done})
        summaries[key] = equal, done
    index = decode(members["case-index"])
    require(index == {
        "schema": "notification-case-index.v1", "synthetic": True,
        "source_manifest_sha256": manifest_hash, "cases": index_rows,
    } and index["synthetic"] is True and all(
        type(row["equal"]) is bool and all(type(flag) is bool for flag in row["done"])
        for row in index["cases"]
    ), "case index mismatch")
    return summaries


def check_paired(members: dict[str, bytes], summaries: dict[str, tuple[bool, list[bool]]]) -> None:
    """Recalculate all paired results and bind the prior audit to those report bytes."""
    rows = []
    for (left, right), criterion in product(combinations(POLICIES, 2), CRITERIA):
        pair = left + "--" + right
        conditions = []
        summary = {"both": 0, "neither": 0, "left_only": [], "right_only": []}
        for trial in TRIALS:
            status = []
            for policy in (left, right):
                equal, done = summaries[policy + "/" + trial]
                status.append({
                    "observation-agreement": equal, "both-on-time": all(done),
                    "joint-pass": equal and all(done),
                }[criterion])
            if status[0] == status[1]:
                result = "both" if status[0] else "neither"
                summary[result] += 1
            else:
                result = "left" if status[0] else "right"
                summary[result + "_only"].append(trial)
            conditions.append({"trial": trial, "result": result})
        rows.append({"left": left, "right": right, "pair": pair, "criterion": criterion,
                     "key": pair + "--" + criterion, "summary": summary, "conditions": conditions})
    paired = members["paired-report"]
    report = decode(paired)
    require(report == {
        "schema": "notification-paired-report.v1", "synthetic": True,
        "source_case_index_sha256": digest(members["case-index"]), "entries": rows,
    } and report["synthetic"] is True and all(
        type(row["summary"][tally]) is int for row in report["entries"] for tally in ("both", "neither")
    ), "paired report mismatch")
    audit = decode(members["pair-audit"])
    require(fields(audit, "schema", "synthetic", "report_sha256", "canonical", "rejections")
            and audit["schema"] == "notification-pair-release-audit.v1"
            and audit["synthetic"] is True and audit["report_sha256"] == digest(paired)
            and audit["canonical"] == "verified", "pair audit does not bind the report")
    failures = audit["rejections"]
    codes = {
        "report-root", "report-header", "report-json", "report-size", "source-digest",
        "entry-grid", "entry-identity", "entry-summary", "entry-conditions",
    }
    require(isinstance(failures, list) and len(failures) == 30 and all(
        fields(row, "id", "rejection") and isinstance(row["id"], str) and row["id"]
        and row["rejection"] in codes for row in failures
    ) and len({row["id"] for row in failures}) == 30, "invalid pair audit verdicts")


def verify(raw: bytes) -> dict:
    """Return exact counts only after the entire capsule passes."""
    members = unpack(raw)
    summaries = read_cases(members)
    check_paired(members, summaries)
    return {"status": "verified", "members": len(members), "cases": len(summaries),
            "paired_reviews": 30, "sha256": digest(raw), "synthetic": True}


def main() -> int:
    """Read a bounded input and print a JSON verdict."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capsule", type=Path)
    args = parser.parse_args()
    try:
        with args.capsule.open("rb") as handle:
            result = verify(handle.read(MAX_CAPSULE + 1))
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as error:
        print(json.dumps({"status": "invalid", "reason": str(error)}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
