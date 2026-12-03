# Eight distinct readiness histories: verified values and a cutoff

The four base histories differ in which hidden action needs slot 1. Add
one variant of each history. In a variant the visible action gets one
additional opportunity at slot 1, 2, or 3, besides the original slot 4.
For each added-slot setting, use all four base and four variant
histories. The visible action and every hidden action are still due at
slot 4. The variant input is distinct, not a duplicated constraint.

| Extra opportunity | Verified worst-history value | Local legal plans | Candidate LP columns | Raw cross-history product, not constructed |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 3/4 | 1,484 | 101 | 1,314,150,796,503,418,896 |
| 2 | 3/4 | 1,416 | 181 | 935,976,560,656,121,856 |
| 3 | Inconclusive | 1,416 | 601 | 935,976,560,656,121,856 |

These counts compare the raw candidate search spaces, not elapsed time.
Local plans and exact certificates were checked for both passing
settings. In the third setting the additional observation arrives
later, so compression must preserve a longer shared prefix. Even with
the same local plan count, 601 columns exceed the solver's cap of 256.
The cutoff is not evidence that the third optimum is smaller. This is
an artificial stress test, not a production workload.

```text
python tools/run_receipt_glue_stress.py artifacts/receipt-glue/stress.json --proof artifacts/receipt-glue/eight.json
python tools/check_receipt_glue_proof.py artifacts/receipt-glue/eight.json
```
