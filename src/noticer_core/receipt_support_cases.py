"""Freeze example inputs for the portable minimal-support evidence."""

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_family import same_receipt
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_sparse_fixture import eight_histories

FIXTURES = ("three", "four", "eight-1", "eight-2", "eight-3")
VIEWS = {
    "none": frozenset(),
    "visible": frozenset({"visible"}),
    "shadow": frozenset({"shadow"}),
    "joint": frozenset({"visible", "shadow"}),
}


def fixture(name: str, view: str, failure: bool = False) -> GlueGame:
    if type(name) is not str or name not in FIXTURES:
        raise ValueError("unknown registered fixture")
    if type(view) is not str or view not in VIEWS or type(failure) is not bool:
        raise ValueError("unknown observer or failure setting")
    if name in ("three", "four"):
        base = same_receipt(3 if name == "three" else 4)
    else:
        base = eight_histories(int(name[-1]))
    return GlueGame(base.problem, Observer(VIEWS[view], failure))
