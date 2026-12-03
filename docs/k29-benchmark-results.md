# K29: Exact causal solving without a global schedule product

These are bounded synthetic results. The same K28 three-history fixture
has certified optimal value 3/4. Full comparison on the predeclared
84-triplet grid reports 84 exact agreements and zero disagreements or
cutoffs. The K28 coalition case, previously inconclusive in the tuple
solver, now directly verifies zero with a local LP of 54 columns and
104 rows, plus independent verification.

| Fixture | Local legal plans counted | Raw cross-history product size | LP columns | Guaranteed value |
| --- | ---: | ---: | ---: | ---: |
| K28, one receiver | 53 | 5,508 | 28 | 3/4 |
| K28, coalition | 53 | 5,508 | 54 | 0 |
| Same receipt, three histories | 102 | 39,304 | 25 | 2/3 |
| Same receipt, four histories | 648 | 688,747,536 | 41 | 3/4 |

The raw product is the product of measured per-history legal plan counts,
before cross-history causality filtering. It is **not** the number of
legal joint policies, and for the four-history fixture it was not
enumerated. Each three-history subset of that fixture instead verifies
utility one with the same deterministic visible receipt.

One local Windows AMD64 run with Python 3.11.9, one warmup per method and
nine alternating-order measurements per method, verified every sample.
The median on the K28 single receiver was 42.786 ms for the local solver
and 137.148 ms for the tuple solver (about 3.2 times in this fixture).
The four-history local solver ran at a median of 117.339 ms; there is no
tuple time for that fixture. These times include construction and
verification, not environment startup, and are not general speed claims.

```text
python tools/receipt_glue_bench.py --rounds 9
python tools/run_receipt_glue_study.py artifacts/receipt-glue/report.json --grid
python tools/write_receipt_glue_proof.py artifacts/receipt-glue/four.json
python tools/check_receipt_glue_proof.py artifacts/receipt-glue/four.json
```
