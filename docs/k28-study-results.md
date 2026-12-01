# K28: One causal law across three histories

The modeled authorization, deadlines and capacities are identical.
Only private readiness differs, and future readiness is unavailable
at decision time. The observer sees a synthetic decoded receipt.

| Comparison on the same fixture | Worst-history complete delivery |
| --- | ---: |
| Independently optimized causal pairs | 1 for every pair |
| Full three histories with foresight | 1 |
| Full three histories without an observer | 1 |
| Three histories with one common causal receipt law | 3/4 |
| Same receipt trace on each seed | 1/2 |
| One receiver plus visible failure | 1/2 |
| Direct coalition computation | Inconclusive |

The coalition has 699 structural columns, beyond the direct cap of 256.
Separately, the independently verified offline relaxation gives an
upper bound of zero on the identical coalition input. Removing causal
restrictions can only increase the optimum, and common silence attains
zero. This indirect bound does not turn the direct tableau cutoff into
a verified direct result.

All 84 distinct triples from a fixed nine-tape family were verified.
Each of two hidden actions has a nonempty subset of the last two slots
in addition to the common first slot. The visible action is available
in the last two slots. Enumerate all distinct unordered triples.

The minimum of individually optimized pairs overestimated the
full value in 8 cases and tied in 76. Every overestimate was a case
where all pairs attain 1 but the full class does not. Distribution
matching improved over per-seed matching in 14 cases and tied in 70.
These are complete counts for the registered synthetic grid, not
population estimates or evidence of deployed privacy.

```text
python tools/run_receipt_tri_study.py artifacts/receipt-tri/report.json --grid
python tools/write_receipt_tri_proof.py artifacts/receipt-tri/proof.json
python tools/check_receipt_tri_proof.py artifacts/receipt-tri/proof.json
```
