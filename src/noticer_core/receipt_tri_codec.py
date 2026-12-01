"""Decode bounded path tuples and signed trace potentials."""

import re
from fractions import Fraction
from typing import Any

from noticer_core.receipt_limit_law_codec import decode_law
from noticer_core.receipt_online_codec import read_trace
from noticer_core.receipt_tri_lp import MAX_COLUMNS, MAX_TRACE_LABELS
from noticer_core.receipt_tri_witness import Law, Potential
from noticer_core.slot_mix_json import exact_members

SIGNED = re.compile(r"-?(?:0|[1-9][0-9]{0,29})(?:/[1-9][0-9]{0,29})?")


def read_potential(raw: Any) -> Potential:
    """A trace potential is signed and need not sum to one."""
    if type(raw) is not list or not 1 <= len(raw) <= MAX_TRACE_LABELS:
        raise ValueError("invalid potential dimension")
    rows = []
    for item in raw:
        item = exact_members(item, {"trace", "height"})
        token = item["height"]
        if type(token) is not str or SIGNED.fullmatch(token) is None:
            raise ValueError("invalid signed rational")
        height = Fraction(token)
        if str(height) != token:
            raise ValueError("noncanonical potential")
        rows.append((read_trace(item["trace"]), height))
    return tuple(rows)


def read_law(raw: Any) -> Law:
    """Each seed must describe one path for each of the three histories."""
    if type(raw) is not list or not 1 <= len(raw) <= MAX_COLUMNS:
        raise ValueError("invalid certificate support")
    support = []
    for item in raw:
        item = exact_members(item, {"plans", "mass"})
        plans = item["plans"]
        if type(plans) is not list or len(plans) != 3:
            raise ValueError("missing path")
        items = [decode_law([{"plan": p, "mass": item["mass"]}])[0] for p in plans]
        support.append(((items[0][0], items[1][0], items[2][0]), items[0][1]))
    return tuple(support)
