from noticer_core.receipt_support_matrix import comparison


def test_matched_failure_controls_and_complete_registered_matrix():
    report, proofs = comparison()
    assert not report["empirical"]
    rows = {(r["fixture"], r["view"], r["failure"]): r for r in report["results"]}
    assert len(report["results"]) == len(rows) == 40
    for key, row in rows.items():
        name, view, failure = key
        opposite = rows[name, view, not failure]
        assert (row["value"], row["minimal_cores"]) == (
            opposite["value"], opposite["minimal_cores"],
        )
        twin = {"none": "visible", "visible": "none", "shadow": "joint", "joint": "shadow"}[view]
        assert row["value"] == rows[name, twin, failure]["value"]
    assert set(proofs) == {"visible", "joint"}
