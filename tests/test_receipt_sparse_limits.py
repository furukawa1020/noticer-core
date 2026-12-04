import pytest

from noticer_core.receipt_sparse_limits import Limits


@pytest.mark.parametrize("options", [{"batch": 0}, {"rounds": True}, {"check": 20001}])
def test_work_budgets_cannot_be_silently_coerced(options):
    with pytest.raises(ValueError, match="budget"):
        Limits(**options)
