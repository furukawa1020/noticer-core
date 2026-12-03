from fractions import Fraction

import pytest

from noticer_core.receipt_glue_codec import read_prices


def test_signed_pricing_and_event_shape_are_checked():
    raw = {"link": [0, 1, 2], "kind": "prefix", "token": [["a", 1]], "height": "-1/2"}
    assert read_prices([raw])[0].value == Fraction(-1, 2)
    for changed in ({**raw, "height": "-0"}, {**raw, "token": [["a", True]]}):
        with pytest.raises(ValueError):
            read_prices([changed])
