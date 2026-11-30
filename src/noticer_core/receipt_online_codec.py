"""Decode bounded serialized online evidence without interpreting it as empirical."""

import re
from fractions import Fraction
from typing import Any

from noticer_core.receipt_limit_law_codec import decode_law
from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_online_potential import Potential
from noticer_core.receipt_online_replay import PairLaw
from noticer_core.slot_mix_json import exact_members

_NUMBER = re.compile(r"(?:0|[1-9][0-9]{0,29})(?:/[1-9][0-9]{0,29})?")


def read_trace(raw: Any) -> Trace:
    """Convert bounded receipt event arrays; no projection values are trusted."""
    if type(raw) is not list or len(raw) > 4 or any(
        type(event) is not list or len(event) != 3 or type(event[0]) is not int
        or not 0 <= event[0] <= 3
        or any(type(text) is not str or len(text) > 64 for text in event[1:])
        for event in raw
    ):
        raise ValueError("invalid receipt trace")
    return tuple((event[0], event[1], event[2]) for event in raw)


def read_potential(raw: Any) -> Potential:
    """A potential is canonical nonnegative rational, not a probability."""
    if type(raw) is not list or not 1 <= len(raw) <= 128:
        raise ValueError("invalid potential list")
    rows = []
    for row in raw:
        row = exact_members(row, {"trace", "height"})
        token = row["height"]
        if type(token) is not str or _NUMBER.fullmatch(token) is None:
            raise ValueError("invalid potential height")
        value = Fraction(token)
        if str(value) != token or value > 128:
            raise ValueError("out-of-range or noncanonical potential")
        rows.append((read_trace(row["trace"]), value))
    return tuple(rows)


def read_joint_law(raw: Any) -> PairLaw:
    """Read each exact random seed's two paths and one shared mass."""
    if type(raw) is not list or not 1 <= len(raw) <= 256:
        raise ValueError("invalid joint law support")
    rows = []
    for row in raw:
        row = exact_members(row, {"left", "right", "mass"})
        a = decode_law([{"plan": row["left"], "mass": row["mass"]}])
        b = decode_law([{"plan": row["right"], "mass": row["mass"]}])
        rows.append(((a[0][0], b[0][0]), a[0][1]))
    return tuple(rows)
