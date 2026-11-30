from fractions import Fraction

import pytest

from noticer_core.receipt_online_codec import read_joint_law, read_potential


def test_potential_height_need_not_be_a_unit_probability():
    assert read_potential([{"trace": [], "height": "3/2"}]) == (((), Fraction(3, 2)),)
    with pytest.raises(ValueError):
        read_potential([{"trace": [[1, "a", "b"]], "height": "2/4"}])
    with pytest.raises(ValueError):
        read_joint_law([{"left": [["a", True]], "right": [], "mass": "1"}])
