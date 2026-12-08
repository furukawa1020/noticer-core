import pytest

from noticer_core.notification_contract import FaultAt, Trial
from noticer_core.notification_trials import TRIALS


@pytest.mark.parametrize("pair", [(True, 3), (3, 3), (3, 2), (1, 4), (1, None)])
def test_pair_requires_ordered_bounded_readiness(pair):
    with pytest.raises(ValueError):
        Trial("bad", pair)


def test_no_fault_coordinates_repeat():
    point = FaultAt("primary", 3, "unavailable")
    with pytest.raises(ValueError):
        Trial("bad", (1, 3), (point, point))
    assert len({case.name for case in TRIALS}) == len(TRIALS) == 6
