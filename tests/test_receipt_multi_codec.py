import json
from dataclasses import asdict

import pytest

from noticer_core.receipt_multi_codec import decode_worlds
from noticer_core.receipt_multi_fixture import missing_one


def test_every_history_must_share_the_anchor_contract():
    data = json.loads(json.dumps(asdict(missing_one())))
    assert decode_worlds(data["worlds"], data["recipients"]) == missing_one()
    data["worlds"][2]["capacities"] = [2, 1, 1]
    with pytest.raises(ValueError, match="public"):
        decode_worlds(data["worlds"], data["recipients"])
