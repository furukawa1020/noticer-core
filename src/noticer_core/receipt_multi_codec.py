"""Decode a finite history class using the previous validated pair codec."""

from typing import Any

from noticer_core.receipt_limit_tapes import decode_histories
from noticer_core.receipt_multi_contract import MAX_HISTORIES, MultiProblem


def decode_worlds(histories: Any, recipients: Any) -> MultiProblem:
    """Do not coerce a missing or oversize class into a different constraint."""
    if type(histories) is not list or not 2 <= len(histories) <= MAX_HISTORIES:
        raise ValueError("invalid history list")
    anchor = decode_histories(histories[:2], recipients)
    remaining = tuple(
        decode_histories([histories[0], raw], recipients).worlds[1] for raw in histories[2:]
    )
    return MultiProblem((*anchor.worlds, *remaining), anchor.recipients)
