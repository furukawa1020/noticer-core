"""Portable upper-reuse and full-policy evidence for a registered synthetic case."""

import json

from noticer_core.receipt_glue_bundle import dump, parse
from noticer_core.receipt_glue_codec import read_law
from noticer_core.receipt_sparse_fixture import eight_histories
from noticer_core.receipt_sparse_lift import LiftProof, restriction
from noticer_core.slot_mix_json import decode_json, exact_members

SCHEMA = "synthetic-history-extension-certificate.v1"


def dump_extension(reveal: int, proof: LiftProof) -> bytes:
    """Use the established local-plan codec for the independently checked upper."""
    base = restriction(eight_histories(reveal), len(proof.upper.laws))
    body = {
        "schema": SCHEMA,
        "empirical": False,
        "reveal": reveal,
        "upper": json.loads(dump(base, proof.upper)),
        "laws": [[{"plan": p, "mass": str(m)} for p, m in law] for law in proof.laws],
    }
    return (json.dumps(body, sort_keys=True, separators=(",", ":")) + "\n").encode()


def parse_extension(raw: bytes) -> tuple[int, LiftProof]:
    """Reject changed observer, contract or history subset before replay."""
    body = exact_members(decode_json(raw), {"schema", "empirical", "reveal", "upper", "laws"})
    if body["schema"] != SCHEMA or body["empirical"] is not False:
        raise ValueError("wrong evidence model")
    reveal = body["reveal"]
    game = eight_histories(reveal)
    base, upper = parse(json.dumps(body["upper"]).encode())
    if base != restriction(game, len(upper.laws)):
        raise ValueError("upper certificate is not for the stated history restriction")
    if type(body["laws"]) is not list or len(body["laws"]) != len(game.problem.worlds):
        raise ValueError("missing extended policy")
    return reveal, LiftProof(upper, tuple(map(read_law, body["laws"])))
