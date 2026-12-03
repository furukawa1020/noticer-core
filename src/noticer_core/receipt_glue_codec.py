"""Decode signed prefix or receipt prices without trusting graph labels."""

import re
from fractions import Fraction
from typing import Any

from noticer_core.receipt_glue_dual import Price
from noticer_core.receipt_glue_lp import MAX_COLUMNS, MAX_ROWS, ConstraintLabel
from noticer_core.receipt_glue_tree import Link
from noticer_core.receipt_limit_distribution import PlanLaw
from noticer_core.receipt_limit_law_codec import decode_law
from noticer_core.slot_mix_json import exact_members

SIGNED = re.compile(r"-?(?:0|[1-9][0-9]{0,29})(?:/[1-9][0-9]{0,29})?")


def read_prices(raw: Any) -> tuple[Price, ...]:
    """Reject malformed, oversized and noncanonical price records."""
    if type(raw) is not list or len(raw) > MAX_ROWS:
        raise ValueError("invalid price count")
    result = []
    for item in raw:
        item = exact_members(item, {"link", "kind", "token", "height"})
        edge, kind, token, height = (item[name] for name in ("link", "kind", "token", "height"))
        if type(edge) is not list or len(edge) != 3 or any(type(x) is not int for x in edge):
            raise ValueError("invalid link")
        if kind not in ("prefix", "receipt") or type(token) is not list or len(token) > 6:
            raise ValueError("invalid signature")
        for event in token:
            if type(event) is not list:
                raise ValueError("invalid event")
            fields = (str, int) if kind == "prefix" else (int, str, str)
            if len(event) != len(fields) or any(
                type(v) is not t or (t is str and len(v) > 64)
                for v, t in zip(event, fields, strict=True)
            ):
                raise ValueError("invalid event shape")
        if type(height) is not str or SIGNED.fullmatch(height) is None:
            raise ValueError("invalid signed price")
        value = Fraction(height)
        if str(value) != height:
            raise ValueError("noncanonical signed price")
        result.append(Price(ConstraintLabel(Link(*edge), kind, tuple(map(tuple, token))), value))
    return tuple(result)


def read_law(raw: Any) -> PlanLaw:
    """Use the bounded base codec on individual support entries."""
    if type(raw) is not list or not 1 <= len(raw) <= MAX_COLUMNS:
        raise ValueError("invalid local law size")
    return tuple(decode_law([item])[0] for item in raw)
