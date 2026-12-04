"""Build the exact LP on the chosen columns, not the whole local catalog."""

from noticer_core.receipt_glue_dual import GlueProof, extract
from noticer_core.receipt_glue_lp import program_for
from noticer_core.receipt_glue_primal import local_laws
from noticer_core.receipt_glue_tree import Link
from noticer_core.receipt_sparse_seed import ColumnSets
from noticer_core.receipt_tri_simplex import optimize


def restricted(
    active: ColumnSets, links: tuple[Link, ...], pivots: int
) -> tuple[GlueProof, int]:
    """Missing equality tokens have zero price until a column introduces them."""
    program, labels = program_for(active, links)
    answer = optimize(program, pivots)
    return extract(local_laws(active, answer), labels, answer), len(program.rows)
