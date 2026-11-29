# Bounded cost and non-results

The declared class has two to eight histories, at most five slots and five
unit actions. Per-history Cartesian checking considers at most 6^5 complete
or partial placement vectors; absent slots, capacity violations and deadline
rules are still accounted for. Witness construction uses a different
capacity-pruned enumerator. At most 2^8 distinct success masks are kept
before dominance reduction.

`python tools/receipt_multi_work_budget.py` varies the history count at a
fixed three-slot horizon. Repeated traces do not change the utility value,
but they still represent additional checker work. Setting a per-history
verification budget one below the largest Cartesian domain yields
`inconclusive`; meeting the budget yields a verified answer on these fixtures.
This does not supply a production runtime or memory benchmark.
