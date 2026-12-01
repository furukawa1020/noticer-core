# Bounded computation

Exactly three histories and at most three unit actions and slots are
supported. Each path's pre-filter schedule space is at most 4^3. The
certificate requires an independent scan of legal deterministic paths.
The search and independent scan have separate 50,000-candidate bounds.
The rational tableau has at most 256 structural columns and 48 trace
labels, with a 1,024-pivot cap. These caps are not performance claims.

Run `python tools/receipt_tri_budget.py` to report deterministic counts
and exact statuses for the single receiver and coalition. A label or
column cutoff makes the direct result inconclusive, never verified zero.
