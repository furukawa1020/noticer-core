from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_catalog import common_catalog
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_trace_missing_in_one_history_is_excluded_even_if_successful_elsewhere():
    early = SharedSlotCase((1, 1), (SharedAction("a", 1, (0,)),))
    late = SharedSlotCase((1, 1), (SharedAction("a", 1, (1,)),))
    game = MultiProblem((early, early, late), (("a", "one"),))
    catalog = common_catalog(game, Observer(frozenset({"one"})), max_steps=50)
    assert len(catalog) == 1 and catalog[0].trace == () and catalog[0].mask == 0
