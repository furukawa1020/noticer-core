# K27: Separate foresight from per-seed matching

These are finite synthetic readiness games. Utility is the probability that
every authorized action is delivered before its deadline, in the worst
of two histories. Recipients see decoded logical events, not physical
time, wire metadata, or the random seed.

| Fixture | Offline equality | Causal, no privacy | Equal observed law | Equal on each seed | Joint observer |
| --- | ---: | ---: | ---: | ---: | ---: |
| Hidden future changes the first send | 1 | 1/2 | 1/2 | 1/2 | 0 |
| Two opposite receipt traces | 1 | 1 | 1 | 1/2 | 0 |

The trace-swap fixture dispatches either of two hidden actions in the first
slot. Later, matching the visible trace on that seed prevents full utility in
one world. But the two successful seeds produce opposite receipt edges.
Cycling them with equal mass yields the same receipt distribution while both
histories always complete. A coalition that additionally sees the hidden
recipient drops the optimal value to zero.

The fixed grid varies both hidden actions' eligibility independently over
all four subsets of the last two slots, with both available initially and
the visible action available only in the last two slots. For the 16
readiness patterns, inspect every unordered pair including self-pairs.
All 136 cases were verified. Distribution matching improves over seedwise
matching in 9, ties in 127, and never loses. The offline relaxation is
strictly optimistic in 15. Omitting the observer is also strictly optimistic
in 15. These two counts need not mark the same cases.

Reproduce with an editable install or PYTHONPATH=src:

```text
python tools/run_receipt_online_study.py artifacts/receipt-online/comparison.json
python tools/write_receipt_online_proof.py artifacts/receipt-online/proof.json
python tools/check_receipt_online_proof.py artifacts/receipt-online/proof.json
```
