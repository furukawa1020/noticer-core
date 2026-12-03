from noticer_core.receipt_glue_bundle import dump, parse
from noticer_core.receipt_glue_family import same_receipt
from noticer_core.receipt_glue_solve import solve, verify


def test_four_world_artifact_roundtrips_without_rebuilding_joint_choices():
    game = same_receipt(4)
    proof = solve(game).proof
    assert proof is not None
    raw = dump(game, proof)
    decoded = parse(raw)
    assert verify(*decoded)
    assert dump(*decoded) == raw
