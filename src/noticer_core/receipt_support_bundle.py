"""A strict portable certificate for one registered fixture and observer."""

import json
from typing import Any

from noticer_core.receipt_glue_codec import read_law
from noticer_core.receipt_limit_distribution import PlanLaw
from noticer_core.receipt_support_cases import fixture
from noticer_core.receipt_support_evidence import OmissionWitness, SupportEvidence
from noticer_core.receipt_support_indices import checked_subset
from noticer_core.receipt_support_subsets import MAX_SUBSETS
from noticer_core.slot_mix_json import decode_json, exact_members
from noticer_core.slot_mix_rational import decode_probability

SCHEMA = "synthetic-minimal-receipt-support-certificate.v1"


def _pack(laws: tuple[PlanLaw, ...]) -> list:
    return [[{"plan": plan, "mass": str(mass)} for plan, mass in law] for law in laws]


def dump_support(name: str, view: str, failure: bool, proof: SupportEvidence) -> bytes:
    fixture(name, view, failure)
    body = {
        "schema": SCHEMA, "empirical": False, "fixture": name, "view": view, "failure": failure,
        "value": str(proof.value), "laws": _pack(proof.laws), "cores": proof.cores,
        "weaker": [{"indices": w.indices, "laws": _pack(w.laws)} for w in proof.weaker],
    }
    return (json.dumps(body, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _read_indices(raw: Any, size: int) -> tuple[int, ...]:
    if type(raw) is not list or len(raw) > size:
        raise ValueError("invalid history list")
    return checked_subset(size, tuple(raw))


def _read_laws(raw: Any, count: int) -> tuple[PlanLaw, ...]:
    if type(raw) is not list or len(raw) != count:
        raise ValueError("wrong number of local laws")
    return tuple(map(read_law, raw))


def load_support(raw: bytes) -> tuple[str, str, bool, SupportEvidence]:
    data = exact_members(decode_json(raw), {
        "schema", "empirical", "fixture", "view", "failure", "value", "laws", "cores", "weaker",
    })
    if data["schema"] != SCHEMA or data["empirical"] is not False:
        raise ValueError("wrong evidence model")
    name, view, failure = (data[k] for k in ("fixture", "view", "failure"))
    size = len(fixture(name, view, failure).problem.worlds)
    if any(type(data[k]) is not list or len(data[k]) > MAX_SUBSETS for k in ("cores", "weaker")):
        raise ValueError("invalid certificate subset collections")
    cores = tuple(_read_indices(row, size) for row in data["cores"])
    weaker = []
    for row in data["weaker"]:
        item = exact_members(row, {"indices", "laws"})
        indices = _read_indices(item["indices"], size)
        weaker.append(OmissionWitness(indices, _read_laws(item["laws"], len(indices))))
    return name, view, failure, SupportEvidence(
        decode_probability(data["value"]), _read_laws(data["laws"], size), cores, tuple(weaker),
    )
