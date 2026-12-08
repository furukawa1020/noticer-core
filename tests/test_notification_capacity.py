import pytest

from noticer_core.notification_capacity import Reservation, check_assignment
from noticer_core.notification_capacity_baseline import greedy
from noticer_core.notification_capacity_bound import CapacityBound, bound, verify
from noticer_core.notification_capacity_match import matching
from noticer_core.notification_capacity_run import run_reserved

CONTENTION = (Reservation("primary", 4, (3, 4)), Reservation("secondary", 4, (3,)))
IMPOSSIBLE = (Reservation("primary", 4, (3,)), Reservation("secondary", 4, (3,)))


def test_matching_beats_plain_deadline_order_but_not_stronger_baseline():
    assert greedy(CONTENTION) == (("primary", 3),)
    assert matching(CONTENTION) == greedy(CONTENTION, scarcity=True)
    assert verify(CONTENTION, matching(CONTENTION), bound(CONTENTION))


def test_slot_conflict_deficit_and_forgery_are_distinguished():
    assert bound(IMPOSSIBLE) == CapacityBound(("primary", "secondary"), (3,))
    assert verify(IMPOSSIBLE, matching(IMPOSSIBLE), bound(IMPOSSIBLE))
    assert not verify(IMPOSSIBLE, matching(IMPOSSIBLE), CapacityBound(("primary",), ()))
    assert not check_assignment(IMPOSSIBLE, (("primary", 3), ("secondary", 3)))


@pytest.mark.parametrize("rows", [CONTENTION, IMPOSSIBLE])
def test_certified_schedule_is_executed_over_http(rows, tmp_path):
    assigned = matching(rows)
    actual = run_reserved(rows, assigned, tmp_path / "world")
    assert tuple((lane.receiver, lane.delivered) for lane in actual) == tuple(
        (row.receiver, dict(assigned).get(row.receiver)) for row in rows
    )
