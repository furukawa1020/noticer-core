"""Exact column generation with a separately verified final proof."""

from dataclasses import dataclass
from typing import Literal

from noticer_core.receipt_glue_catalog import catalog
from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_dual import GlueProof
from noticer_core.receipt_glue_tree import prefix_tree
from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_sparse_check import independently_checked
from noticer_core.receipt_sparse_limits import Limits
from noticer_core.receipt_sparse_master import restricted
from noticer_core.receipt_sparse_pricing import improving
from noticer_core.receipt_sparse_seed import initial
from noticer_core.receipt_sparse_update import expand


@dataclass(frozen=True)
class SparseResult:
    status: Literal["verified", "invalid", "inconclusive", "rejected"]
    proof: GlueProof | None
    rounds: int
    peak_columns: int
    peak_rows: int
    full_columns: int


DEFAULT_LIMITS = Limits()


def solve_sparse(game: GlueGame, limits: Limits = DEFAULT_LIMITS) -> SparseResult:
    """A retained frontier is not sufficient until global pricing and replay pass."""
    rounds = columns = rows = full_count = 0

    def finish(status, proof=None) -> SparseResult:
        return SparseResult(status, proof, rounds, columns, rows, full_count)

    if type(limits) is not Limits:
        return finish("invalid")
    try:
        links = prefix_tree(game)
        full = catalog(game, links, limits.work)
        full_count = 1 + sum(map(len, full))
        active = initial(game)
        for _ in range(limits.rounds):
            rounds += 1
            columns = max(columns, 1 + sum(map(len, active)))
            proof, size = restricted(active, links, limits.pivots)
            rows = max(rows, size)
            candidates = improving(full, proof, limits.batch)
            if not any(candidates):
                if not independently_checked(game, proof, limits.check):
                    return finish("rejected")
                return finish("verified", proof)
            active = expand(active, candidates)
    except ReceiptCutoff:
        return finish("inconclusive")
    except ValueError:
        return finish("invalid")
    return finish("inconclusive")
