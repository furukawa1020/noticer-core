"""Portable exact shared-receipt certificate with no host metadata."""

import json
from dataclasses import asdict

from noticer_core.receipt_limit_law_codec import decode_law
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_codec import decode_worlds
from noticer_core.receipt_multi_construct import MultiCertificate
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_observer import validate_view
from noticer_core.slot_mix_json import decode_json, exact_members
from noticer_core.slot_mix_rational import decode_probability

SCHEMA = "synthetic-multihistory-receipts.v1"


def export_proof(game: MultiProblem, observer: Observer, cert: MultiCertificate) -> bytes:
    """Serialize rational probability masses exactly."""
    artifact = {
        "schema": SCHEMA, "empirical": False, "game": asdict(game),
        "observer": {"receivers": sorted(observer.receivers), "failure": observer.announce_failure},
        "value": str(cert.value),
        "weights": list(map(str, cert.world_weights)),
        "laws": [
            [{"plan": plan, "mass": str(mass)} for plan, mass in law] for law in cert.laws
        ],
    }
    return (json.dumps(artifact, sort_keys=True, separators=(",", ":")) + "\n").encode()


def parse_proof(raw: bytes) -> tuple[MultiProblem, Observer, MultiCertificate]:
    """Decode only the documented synthetic schema, then require semantic replay."""
    artifact = exact_members(decode_json(raw), {
        "schema", "empirical", "game", "observer", "value", "weights", "laws"
    })
    if artifact["schema"] != SCHEMA or artifact["empirical"] is not False:
        raise ValueError("unknown evidence model")
    raw_game = exact_members(artifact["game"], {"worlds", "recipients"})
    game = decode_worlds(raw_game["worlds"], raw_game["recipients"])
    visible = exact_members(artifact["observer"], {"receivers", "failure"})
    names = visible["receivers"]
    if type(names) is not list or len(names) > 5 or any(
        type(name) is not str or len(name) > 64 for name in names
    ) or names != sorted(set(names)):
        raise ValueError("noncanonical receiver array")
    observer = Observer(frozenset(names), visible["failure"])
    validate_view(game, observer)
    weights, laws = artifact["weights"], artifact["laws"]
    if any(type(array) is not list or len(array) != len(game.worlds) for array in (weights, laws)):
        raise ValueError("missing law or world weight")
    return game, observer, MultiCertificate(
        decode_probability(artifact["value"]),
        tuple(map(decode_probability, weights)), tuple(map(decode_law, laws)),
    )
