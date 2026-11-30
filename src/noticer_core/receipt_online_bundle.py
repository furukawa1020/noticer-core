"""Portable exact certificate tagged with the modeled information order."""

import json
from dataclasses import asdict

from noticer_core.receipt_limit_observer import Observer, check_observer
from noticer_core.receipt_limit_tapes import decode_histories
from noticer_core.receipt_online_codec import read_joint_law, read_potential
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.receipt_online_solve import OnlineCertificate
from noticer_core.slot_mix_json import decode_json, exact_members
from noticer_core.slot_mix_rational import decode_probability

SCHEMA = "synthetic-causal-receipt-proof.v1"


def export_proof(game: OnlineGame, observer: Observer, proof: OnlineCertificate) -> bytes:
    """Deterministic exact export; histories included are synthetic fixtures."""
    data = {
        "schema": SCHEMA, "empirical": False, "game": asdict(game.instance),
        "observer": {"receivers": sorted(observer.receivers), "failure": observer.announce_failure},
        "seedwise": proof.seedwise, "value": str(proof.value), "q": str(proof.q),
        "law": [{"left": p[0], "right": p[1], "mass": str(mass)} for p, mass in proof.law],
        "potential": [{"trace": trace, "height": str(height)} for trace, height in proof.witness],
    }
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def parse_proof(raw: bytes) -> tuple[OnlineGame, Observer, OnlineCertificate]:
    """Read the exact claim without running either optimizer."""
    data = exact_members(decode_json(raw), {
        "schema", "empirical", "game", "observer", "seedwise", "value", "q", "law", "potential"
    })
    if data["schema"] != SCHEMA or data["empirical"] is not False:
        raise ValueError("incorrect evidence schema")
    raw_game = exact_members(data["game"], {"worlds", "recipients"})
    game = OnlineGame(decode_histories(raw_game["worlds"], raw_game["recipients"]))
    view = exact_members(data["observer"], {"receivers", "failure"})
    names = view["receivers"]
    if type(names) is not list or len(names) > 3 or any(
        type(name) is not str or len(name) > 64 for name in names
    ) or names != sorted(set(names)) or type(data["seedwise"]) is not bool:
        raise ValueError("invalid observer mode")
    observer = Observer(frozenset(names), view["failure"])
    check_observer(game.instance, observer)
    return game, observer, OnlineCertificate(
        decode_probability(data["value"]), decode_probability(data["q"]),
        read_joint_law(data["law"]), read_potential(data["potential"]), data["seedwise"],
    )
