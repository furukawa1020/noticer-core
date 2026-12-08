from copy import deepcopy

import pytest

from noticer_core.notification_metrics import summarize
from noticer_core.notification_study import study


@pytest.fixture(scope="module")
def report():
    return study()


def test_complete_matrix_includes_same_trace_but_deadline_misses(report):
    summary = report["summary"]
    assert summary["identical_reserve_baselines"] == ["reserve-2"]
    assert summary["policies"]["reserve-0"]["equal_joint_pairs"] == summary["pairs_per_policy"]
    assert summary["policies"]["reserve-0"]["complete_worlds"] < summary["worlds_per_policy"]
    assert summary["policies"]["public-window"]["complete_worlds"] == summary["worlds_per_policy"]
    assert summary["policies"]["immediate"]["equal_joint_pairs"] < summary["pairs_per_policy"]


def test_record_reconciliation_rejects_missing_rows_and_fake_delivery(report):
    records = deepcopy(report["records"])
    with pytest.raises(ValueError):
        summarize(records[:-1])
    records[0]["worlds"][0][0]["delivered"] = 5
    with pytest.raises(ValueError):
        summarize(records)


def test_record_reconciliation_rejects_boolean_slot_alias(report):
    records = deepcopy(report["records"])
    records[0]["worlds"][0][0]["events"][0][0] = True
    with pytest.raises(ValueError):
        summarize(records)
