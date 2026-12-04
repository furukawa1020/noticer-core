# Why adding priced columns preserves the exact bound

The restricted master is the K29 local-law LP with a subset of legal plans.
It can always start with the silent plan in each history. Omitted rows for
tokens not present in the master have price zero. The extracted upper
witness has normalized history weights and signed prefix and receipt
potentials.

The score of each local plan is its weighted completion plus the incident
signed potentials. The restricted dual bounds this score by its objective
at history zero and by zero in other histories. A candidate whose score
exceeds its bound invalidates that restricted dual for the full LP. Add a
deterministic batch of violating candidates and solve again. Dominance in
the full local catalog is safe because two identical tokens differ only
in utility, which is weighted nonnegatively.

When no omitted plan exceeds the bounds, their sum is a global upper bound
by the cancellation theorem. The attained local laws remain legal and
have matching prefix and receipt marginals. The verifier does not trust
the column selection algorithm; it enumerates each original world locally
and checks the complete upper and lower witnesses. A restricted zero is
not an infeasibility certificate when an omitted column violates it.
