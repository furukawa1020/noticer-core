from noticer_core.receipt_glue_family import same_receipt
from noticer_core.receipt_glue_tree import prefix_tree
from noticer_core.receipt_sparse_master import restricted
from noticer_core.receipt_sparse_seed import initial


def test_initial_master_is_exact_but_not_yet_a_global_upper_bound():
    game = same_receipt(4)
    proof, size = restricted(initial(game), prefix_tree(game), 100)
    assert proof.value == 0 and size > 4
