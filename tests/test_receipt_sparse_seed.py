from noticer_core.receipt_glue_family import same_receipt
from noticer_core.receipt_sparse_seed import initial


def test_silent_columns_do_not_promise_any_delivery():
    family = initial(same_receipt(4))
    assert len(family) == 4
    assert all(group[0].schedule == () and not group[0].success for group in family)
