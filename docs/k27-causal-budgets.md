# Bounded causal receipt checking

There are exactly two fixed possible histories; each has at most three
actions and three slots. The observer does not read a chosen seed or any
unmodeled out-of-band state. Private readiness can change over slots, and
is known at the current slot, never in advance. Public capacities are fixed.

Each history has at most 4^3 action assignments before capacity filtering.
Pair construction and independent checking have separate caps of 8,192.
Simple-cycle exploration has a separate 120,000-work limit; the number of
cycles can grow exponentially. The finite cutoffs are safeguards, not
asymptotic performance guarantees. An enumeration cutoff leaves no proof.
Run `python tools/receipt_online_budget.py` to see the minimum deterministic
work counts at which the two registered examples verify.
