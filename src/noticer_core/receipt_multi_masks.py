"""Collapse identical and dominated complete-delivery vectors."""

from noticer_core.receipt_multi_catalog import TraceChoice
from noticer_core.slot_mix_masks import maximal_masks


def frontier(catalog: tuple[TraceChoice, ...]) -> tuple[TraceChoice, ...]:
    """Order by mask and retain one canonical trace representative each."""
    representatives: dict[int, TraceChoice] = {}
    for item in catalog:
        representatives.setdefault(item.mask, item)
    return tuple(representatives[mask] for mask in maximal_masks(representatives))
