from noticer_core.receipt_glue_family import same_receipt
from noticer_core.receipt_glue_tree import prefix_tree
from noticer_core.receipt_sparse_check import independently_checked
from noticer_core.receipt_sparse_master import restricted
from noticer_core.receipt_sparse_seed import initial


def test_restricted_optimum_alone_is_not_a_valid_certificate():
    game = same_receipt(4)
    candidate, _ = restricted(initial(game), prefix_tree(game), 100)
    assert not independently_checked(game, candidate, 20000)
