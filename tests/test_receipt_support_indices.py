import pytest

from noticer_core.receipt_support_indices import checked_subset


@pytest.mark.parametrize("bad", [(), (2, 0), (0, 0), (True,), (-1,), (4,), [0]])
def test_aliases_and_out_of_range_indices_are_not_normalized(bad):
    with pytest.raises(ValueError):
        checked_subset(4, bad)


def test_canonical_noncontiguous_subset_keeps_its_indices():
    assert checked_subset(8, (1, 3, 7)) == (1, 3, 7)
