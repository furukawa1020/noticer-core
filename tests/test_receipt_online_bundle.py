import json

from noticer_core.receipt_online_bundle import export_proof, parse_proof
from noticer_core.receipt_online_fixtures import SINGLE, swapped_traces
from noticer_core.receipt_online_solve import solve_online, verify_certificate


def test_portable_proof_roundtrips_and_cannot_be_relabeled_seedwise():
    game = swapped_traces()
    cert = solve_online(game, SINGLE).certificate
    assert cert is not None
    raw = export_proof(game, SINGLE, cert)
    model = parse_proof(raw)
    assert verify_certificate(*model, budget=1000)
    assert export_proof(*model) == raw
    changed = json.loads(raw)
    changed["seedwise"] = True
    assert not verify_certificate(*parse_proof(json.dumps(changed).encode()), budget=1000)
