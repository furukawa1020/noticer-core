"""Export exact recheckable local-plan evidence in a bounded versioned format."""

import json
from dataclasses import asdict

from noticer_core.receipt_glue_codec import read_law, read_prices
from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_dual import GlueProof
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_codec import decode_worlds
from noticer_core.slot_mix_json import decode_json, exact_members
from noticer_core.slot_mix_rational import decode_probability

SCHEMA = "synthetic-prefix-gluing-certificate.v1"


def dump(game: GlueGame, proof: GlueProof) -> bytes:
    data = {
        "schema": SCHEMA, "empirical": False, "problem": asdict(game.problem),
        "observer": {"receivers": sorted(game.observer.receivers),
                     "failure": game.observer.announce_failure},
        "value": str(proof.value), "weights": list(map(str, proof.weights)),
        "laws": [[{"plan": p, "mass": str(w)} for p, w in law] for law in proof.laws],
        "prices": [
            {"link": [row.label.edge.left, row.label.edge.right, row.label.edge.depth],
             "kind": row.label.kind, "token": row.label.token, "height": str(row.value)}
            for row in proof.prices
        ],
    }
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def parse(raw: bytes) -> tuple[GlueGame, GlueProof]:
    data = exact_members(decode_json(raw), {
        "schema", "empirical", "problem", "observer", "value", "weights", "laws", "prices",
    })
    if data["schema"] != SCHEMA or data["empirical"] is not False:
        raise ValueError("wrong evidence model")
    problem = exact_members(data["problem"], {"worlds", "recipients"})
    decoded = decode_worlds(problem["worlds"], problem["recipients"])
    view = exact_members(data["observer"], {"receivers", "failure"})
    names = view["receivers"]
    if type(names) is not list or len(names) > 5 or any(
        type(name) is not str or len(name) > 64 for name in names
    ) or names != sorted(set(names)):
        raise ValueError("invalid receiver set")
    game = GlueGame(decoded, Observer(frozenset(names), view["failure"]))
    if any(type(data[k]) is not list or len(data[k]) != len(decoded.worlds)
           for k in ("laws", "weights")):
        raise ValueError("missing history evidence")
    return game, GlueProof(
        decode_probability(data["value"]), tuple(map(read_law, data["laws"])),
        tuple(map(decode_probability, data["weights"])), read_prices(data["prices"]),
    )
