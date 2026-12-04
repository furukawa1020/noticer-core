"""Construct transfer witnesses for the registered late-disclosure games."""

from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_sparse_fixture import eight_histories
from noticer_core.receipt_sparse_lift import LiftProof, restriction, verify_lift


def extension_proof(reveal: int) -> LiftProof | None:
    """Match a restricted-game optimum with a full-game legal policy, if possible."""
    game = eight_histories(reveal)
    base_proof = solve(restriction(game, 4)).proof
    if base_proof is None:
        return None
    proof = LiftProof(base_proof, base_proof.laws * 2)
    return proof if verify_lift(game, proof) else None
