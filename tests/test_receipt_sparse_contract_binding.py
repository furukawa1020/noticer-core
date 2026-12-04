import json

import pytest

from noticer_core.receipt_sparse_bundle import dump_extension, parse_extension
from noticer_core.receipt_sparse_extension import extension_proof


def test_bundle_cannot_relabel_a_registered_case_or_accept_missing_law():
    proof = extension_proof(3)
    assert proof is not None
    data = json.loads(dump_extension(3, proof))
    data["laws"].pop()
    with pytest.raises(ValueError):
        parse_extension(json.dumps(data).encode())
    data["reveal"] = True
    with pytest.raises(ValueError):
        parse_extension(json.dumps(data).encode())
