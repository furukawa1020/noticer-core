from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_tree import prefix_tree, word
from noticer_core.receipt_multi_fixture import VISIBLE, missing_one


def test_all_prefix_classes_induce_connected_subpaths():
    game = GlueGame(missing_one(5), VISIBLE)
    words = [word(w) for w in game.problem.worlds]
    links = prefix_tree(game)
    assert len(links) == 4
    for length in range(1, 6):
        for prefix in {w[:length] for w in words}:
            ixs = {i for i, w in enumerate(words) if w[:length] == prefix}
            internal = [e for e in links if {e.left, e.right} <= ixs]
            assert len(internal) == len(ixs) - 1
            assert all(e.depth >= length for e in internal)
