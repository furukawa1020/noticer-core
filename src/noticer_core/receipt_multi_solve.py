"""Search and verify with separate, unambiguous result statuses."""

from dataclasses import dataclass
from typing import Literal

from noticer_core.receipt_limit_enumerate import MAX_STEPS, ReceiptCutoff
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_catalog import common_catalog
from noticer_core.receipt_multi_check import verify_certificate
from noticer_core.receipt_multi_construct import MultiCertificate, from_catalog
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_observer import validate_view
from noticer_core.slot_mix_frontier import MixLimit
from noticer_core.slot_mix_simplex import MAX_PIVOTS


@dataclass(frozen=True)
class MultiResult:
    status: Literal["verified", "invalid", "inconclusive", "rejected"]
    certificate: MultiCertificate | None = None


def solve_multi(
    game: MultiProblem, observer: Observer, *, work: int = MAX_STEPS,
    check_work: int = MAX_STEPS, pivots: int = MAX_PIVOTS,
) -> MultiResult:
    """Do not publish a candidate proof when either computation is incomplete."""
    try:
        validate_view(game, observer)
        if type(pivots) is not int or not 0 < pivots <= MAX_PIVOTS:
            raise ValueError("invalid packing budget")
        catalog = common_catalog(game, observer, max_steps=work)
        cert = from_catalog(catalog, len(game.worlds), pivots)
        valid = verify_certificate(game, observer, cert, check_work)
    except (ReceiptCutoff, MixLimit):
        return MultiResult("inconclusive")
    except ValueError:
        return MultiResult("invalid")
    return MultiResult("verified", cert) if valid else MultiResult("rejected")
