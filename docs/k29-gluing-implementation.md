# From the prefix-gluing theorem to an exact solver

The [prefix-gluing theorem](pairwise-receipt-gluing.md) reduces the joint
mechanism to one law per history. The implementation connects adjacent
lexicographically sorted observation words. This ensures that every
prefix class is connected. A send-prefix histogram and a full observed
receipt histogram must agree on every link.

The LP has a local column per representative plan. Its rows encode
deadline utility, normalized total mass, and the two pushforward
equalities. One normalization row is enough because the equality rows
give the same total mass across the connected graph. The relaxed
mass-at-most-one origin makes the zero point feasible. Common silence
can supply any missing mass without decreasing utility.

A concrete schedule is selected by the conditional probability of its
next send given the observed readiness prefix and the scheduler's own
past sends. Matching prefix laws make this conditional choice independent
of which compatible history was used to calculate it. Replay of the
resulting kernel recovers each prescribed full law. A fixed observation
prefix is a model assumption, not inferred from a user's identity.
