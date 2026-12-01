from noticer_core.receipt_tri_bundle import export, parse
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap
from noticer_core.receipt_tri_solve import solve, verify_proof


def test_certified_ternary_bound_roundtrips_without_optimization():
    case = ternary_gap()
    proof = solve(case, VISIBLE).proof
    assert proof is not None
    raw = export(case, VISIBLE, proof)
    decoded = parse(raw)
    assert verify_proof(*decoded)
    assert export(*decoded) == raw
