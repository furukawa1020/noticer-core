# K26: Independently optimized subset checks do not compose

With the same modeled authorization and deadlines, a synthetic family can
have perfect utility under exact common receipt privacy for *every* subset
missing one history, but zero utility for the full class. The pair and subset
certificates give different common trace laws. They are not inconsistent
certificates about a single mechanism.

| Size | Minimum optimum over all maximal proper subsets | Full optimum, missing support | Full optimum, shared partial support |
| ---: | ---: | ---: | ---: |
| 3 | 1 | 0 | 2/3 |
| 4 | 1 | 0 | 3/4 |
| 5 | 1 | 0 | 4/5 |

In the missing-support family there is one visible action. History i excludes
slot i. Any maximal proper subset can schedule in the excluded history's
slot, but the full class has no common visible successful slot. In the
shared-support family, competing hidden actions prohibit full completion
at slot i in history i, but the visible action alone can still be released
in that slot. The uniform trace law achieves (n - 1)/n and the uniform
world weights give a matching upper bound. Both are checked on actual
finite slot assignments, not merely on a supplied success matrix.

An exhaustive separate grid of all 35 distinct triples of nonempty
three-slot completion subsets found two strict overestimates by the
minimum pair optimum and 33 ties. The largest gap in that grid was 1/3.
Exactly one case had all pairs at one but full utility below one.
The missing-support family is a separate regression example, not a
post-hoc adjustment of those grid counts.

A separate four-by-four **matrix-only** check covered all 1,365 distinct
four-history incidence sets. The minimum pair optimum overestimated in 200
cases, tied in 1,165, and the maximum gap was 2/5. In 91 cases every pair
achieved one while the full class could not. This check recomputes primal
row scores and dual column scores exactly; it does not re-enumerate concrete
unit-action schedule witnesses for all 1,365 cases.

Reproduce with an editable install or PYTHONPATH=src:

```text
python tools/run_receipt_multi_study.py artifacts/receipt-multi/comparison.json
python tools/write_receipt_multi_proof.py artifacts/receipt-multi/proof.json
python tools/check_receipt_multi_proof.py artifacts/receipt-multi/proof.json
```

No empirical privacy, physical timing, physiological data, or production
mechanism are evaluated. The useful claim is a checked quantifier boundary
in the specified model, not a new optimization theorem or a world-first claim.
