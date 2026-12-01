from fractions import Fraction

import pytest

from noticer_core.receipt_tri_codec import read_law, read_potential


def test_signed_values_cannot_be_coerced_to_probabilities():
    assert read_potential([{"trace": [], "height": "-3/2"}]) == (((), Fraction(-3, 2)),)
    with pytest.raises(ValueError):
        read_potential([{"trace": [], "height": "-0"}])
    with pytest.raises(ValueError):
        read_law([{"plans": [[], []], "mass": "1"}])
