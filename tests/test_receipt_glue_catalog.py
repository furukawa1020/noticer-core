from noticer_core.receipt_glue_catalog import catalog
from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_tree import prefix_tree
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_dominance_only_merges_equal_prefixes_and_receipts():
    a = SharedSlotCase((1, 1), (SharedAction("a", 1, (1,)),))
    b = SharedSlotCase((1, 1), (SharedAction("a", 1, (0,)),))
    game = GlueGame(MultiProblem((a, b), (("a", "one"),)), Observer(frozenset()))
    families = catalog(game, prefix_tree(game), 100)
    assert all(len(group) == 1 and group[0].success for group in families)
