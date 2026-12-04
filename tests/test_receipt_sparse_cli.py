import json
import subprocess
import sys
from pathlib import Path

from noticer_core.receipt_sparse_bundle import dump_extension
from noticer_core.receipt_sparse_extension import extension_proof

CHECKER = Path(__file__).resolve().parents[1] / "tools" / "check_receipt_sparse_extension.py"


def test_verified_rejected_invalid_and_cutoff_remain_distinct(tmp_path):
    proof = extension_proof(3)
    assert proof is not None
    path = tmp_path / "extension.json"
    raw = dump_extension(3, proof)
    path.write_bytes(raw)

    def invoke(*extra: str) -> tuple[int, dict]:
        run = subprocess.run(
            [sys.executable, str(CHECKER), str(path), *extra],
            text=True, capture_output=True, check=False,
        )
        return run.returncode, json.loads(run.stdout)

    status, out = invoke()
    assert status == 0 and out["status"] == "verified" and out["value"] == "3/4"
    assert invoke("--max-work", "1") == (3, {"status": "inconclusive"})
    data = json.loads(raw)
    data["upper"]["value"] = "1/2"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert invoke() == (2, {"status": "rejected"})
    data["upper"]["observer"]["receivers"] = []
    path.write_text(json.dumps(data), encoding="utf-8")
    assert invoke() == (2, {"status": "invalid"})
