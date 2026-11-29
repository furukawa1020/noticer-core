from noticer_core.receipt_multi_bundle import export_proof, parse_proof
from noticer_core.receipt_multi_check import verify_certificate
from noticer_core.receipt_multi_fixture import VISIBLE, missing_one
from noticer_core.receipt_multi_solve import solve_multi


def test_every_world_roundtrips_without_reusing_the_constructor():
    game = missing_one()
    output = solve_multi(game, VISIBLE)
    assert output.certificate is not None
    payload = export_proof(game, VISIBLE, output.certificate)
    replay = parse_proof(payload)
    assert verify_certificate(*replay, max_steps=1000)
    assert export_proof(*replay) == payload
