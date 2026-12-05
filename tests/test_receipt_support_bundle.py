import json

import pytest

from noticer_core.receipt_support_bundle import dump_support, load_support
from noticer_core.receipt_support_cases import fixture
from noticer_core.receipt_support_construct import construct
from noticer_core.receipt_support_verify import verify_support


def test_roundtrip_is_byte_stable_and_bound_to_the_declared_fixture():
    scope = "eight-3", "visible", False
    proof = construct(fixture(*scope))
    raw = dump_support(*scope, proof)
    name, view, failure, decoded = load_support(raw)
    assert (name, view, failure) == scope
    assert verify_support(fixture(*scope), decoded)
    assert dump_support(*scope, decoded) == raw
    bad = json.loads(raw)
    bad["empirical"] = True
    with pytest.raises(ValueError):
        load_support(json.dumps(bad).encode())
