# Work limits for local plan certificates

The multihistory contract permits two to eight histories and at most five
actions and five logical slots. The installation does not certify that
every input at these limits completes. Local enumeration and independent
checking each have a 20,000-work budget per history. The tableau is bounded
by 256 structural columns, 224 constraints and 1,024 pivots.

Prefix-compatible plans with the same trace and identical actions up to
their largest incident prefix contribute identical columns, apart from
utility; keep the plan with greater utility. These reductions do not
verify any behavior outside the declared local plan spaces. Whole-plan
enumeration within an individual history can still grow exponentially.

Run `python tools/receipt_glue_work.py` for deterministic counts.
Limit exhaustion returns inconclusive, not a weaker verified optimum.
