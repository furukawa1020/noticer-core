"""A portable three-history receipt certificate tagged with its scope."""

import json
from dataclasses import asdict

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_codec import decode_worlds
from noticer_core.receipt_multi_observer import validate_view
from noticer_core.receipt_tri_codec import read_law, read_potential
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.receipt_tri_witness import TripleProof
from noticer_core.slot_mix_json import decode_json, exact_members
from noticer_core.slot_mix_rational import decode_probability

SCHEMA = "synthetic-ternary-causal-proof.v1"


def export(game: TripleGame, view: Observer, proof: TripleProof) -> bytes:
    """Export only the registered synthetic distribution-matching proof."""
    artifact = {
        "schema": SCHEMA, "empirical": False, "game": asdict(game.problem),
        "observer": {"receivers": sorted(view.receivers), "failure": view.announce_failure},
        "value": str(proof.value), "q": list(map(str, proof.history_weights)),
        "law": [{"plans": plan, "mass": str(mass)} for plan, mass in proof.law],
        "potentials": [
            [{"trace": trace, "height": str(height)} for trace, height in p]
            for p in proof.potentials
        ],
    }
    return (json.dumps(artifact, sort_keys=True, separators=(",", ":")) + "\n").encode()


def parse(raw: bytes) -> tuple[TripleGame, Observer, TripleProof]:
    data = exact_members(decode_json(raw), {
        "schema", "empirical", "game", "observer", "value", "q", "law", "potentials"
    })
    if data["schema"] != SCHEMA or data["empirical"] is not False:
        raise ValueError("unexpected proof model")
    encoded = exact_members(data["game"], {"worlds", "recipients"})
    game = TripleGame(decode_worlds(encoded["worlds"], encoded["recipients"]))
    view = exact_members(data["observer"], {"receivers", "failure"})
    names = view["receivers"]
    if type(names) is not list or len(names) > 3 or any(
        type(name) is not str or len(name) > 64 for name in names
    ) or names != sorted(set(names)):
        raise ValueError("invalid receiver list")
    observer = Observer(frozenset(names), view["failure"])
    validate_view(game.problem, observer)
    q, potentials = data["q"], data["potentials"]
    if type(q) is not list or len(q) != 3 or type(potentials) is not list or len(potentials) != 2:
        raise ValueError("invalid upper witness")
    return game, observer, TripleProof(
        decode_probability(data["value"]), read_law(data["law"]), tuple(map(decode_probability, q)),
        (read_potential(potentials[0]), read_potential(potentials[1])),
    )
