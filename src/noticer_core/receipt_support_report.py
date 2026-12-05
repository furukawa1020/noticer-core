"""An exact, non-empirical display row for one fixed finite model."""

from collections import Counter
from typing import Any

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_support_audit import audit
from noticer_core.receipt_support_construct import construct
from noticer_core.receipt_support_evidence import SupportEvidence
from noticer_core.receipt_support_shape import recognize
from noticer_core.receipt_support_verify import verify_support


def describe(game: GlueGame, *, details: bool) -> tuple[dict[str, Any], SupportEvidence]:
    proof = construct(game)
    if not verify_support(game, proof):
        raise ValueError("support evidence failed independent verification")
    rows = audit(game)
    frequencies = Counter(str(row.value) for row in rows)
    row: dict[str, Any] = {
        "status": "verified",
        "histories": len(game.problem.worlds),
        "types": recognize(game).blocked,
        "subset_count": len(rows),
        "value": str(proof.value),
        "minimum_size": min(map(len, proof.cores)),
        "minimal_cores": proof.cores,
        "weaker_maxima": [w.indices for w in proof.weaker],
        "value_counts": dict(sorted(frequencies.items())),
    }
    if details:
        row["rows"] = [
            {"indices": r.indices, "types": r.kinds, "value": str(r.value)} for r in rows
        ]
    return row, proof
