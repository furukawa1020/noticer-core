"""Recheck a converged sparse result using the original independent scanner."""

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_dual import GlueProof
from noticer_core.receipt_glue_solve import verify


def independently_checked(game: GlueGame, proof: GlueProof, work: int) -> bool:
    """Check every admissible local schedule, not just the active columns."""
    return verify(game, proof, budget=work)
