from dataclasses import replace
from fractions import Fraction

from noticer_core.receipt_online_fixtures import JOINT, swapped_traces
from noticer_core.receipt_online_solve import solve_online, verify_certificate


def test_joint_zero_bound_requires_a_nontrivial_telescoping_witness():
    game = swapped_traces()
    cert = solve_online(game, JOINT).certificate
    assert cert is not None and cert.value == 0
    assert any(height > 0 for _, height in cert.witness)
    flattened = replace(cert, witness=tuple((trace, Fraction()) for trace, _ in cert.witness))
    assert not verify_certificate(game, JOINT, flattened, 8192)
