"""Run the predeclared fixture by observer and failure-notification matrix."""

from typing import Any

from noticer_core.receipt_support_cases import FIXTURES, VIEWS, fixture
from noticer_core.receipt_support_evidence import SupportEvidence
from noticer_core.receipt_support_report import describe
from noticer_core.receipt_support_trace import example

REPORT_SCHEMA = "synthetic-minimal-receipt-support-study.v1"


def comparison() -> tuple[dict[str, Any], dict[str, SupportEvidence]]:
    results = []
    proofs = {}
    for name in FIXTURES:
        for view in VIEWS:
            for failure in (False, True):
                detailed = name == "eight-3" and view in ("visible", "joint") and not failure
                row, proof = describe(fixture(name, view, failure), details=detailed)
                results.append({"fixture": name, "view": view, "failure": failure, **row})
                if detailed:
                    proofs[view] = proof
    return {
        "schema": REPORT_SCHEMA, "empirical": False, "results": results, "trace_example": example(),
    }, proofs
