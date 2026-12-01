# Exact ternary receipt balance

A deterministic causal decision has a path in each of exactly three fixed
histories. At each slot, the local readiness prefix is the scheduler's
only history-specific input. The policy may not choose different sends for
equal local prefixes, even if the full histories differ later. A random
seed is chosen independently of the history before acting.

Each deterministic path tuple has three projected traces and three
deadline-success bits. Exact distribution privacy places a conservation
condition at every trace for history 1 versus 0 and history 2 versus 0.
This is not the single flow balance from the two-history construction.
The same nonnegative seed mass participates in both constraints at once.
A pairwise optimizer can choose different mass assignments and is not a
certificate for the whole class.

A portable lower witness replays the seed masses on all histories and
checks equality of the actual trace histograms and the worst-history
utility. The upper witness assigns a probability vector to histories
and two rational potential maps to trace labels. On every deterministic
tuple, one checks weighted utility plus the two potential differences
against the claimed bound. When averaged under any equal-distribution
mechanism the potentials cancel. The minimum utility over histories is
at most this weighted mean. The checker enumerates paths independently
and does not run the tableau optimization.

For the main fixture, let x be the probability of slot-1 receipt under the
common law. Worlds A and B have at most one combined late success per
seed, so their mean success is at most 1/2 + x. World C can complete only
with a late receipt, so its success is at most 1 - x. Their minimum is at
most 3/4. The witness realizes this at x = 1/4.
