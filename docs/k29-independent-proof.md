# Independent lower and upper evidence

The lower checker replays each declared legal plan and verifies both
pushforward equalities, without trusting the optimizer's chosen columns.
For an upper witness, the signed potentials for each link add to the
parent's score and subtract from the child's score. For any feasible local
laws, the expected potentials cancel. The weighted utility is thus at
most the sum of the adjusted score maxima, calculated independently over
each local schedule set. Exact equality with the attained value certifies
optimality, with no search over joint plan tuples in the checker.

Probability gluing on acyclic schemas is classical
([Atserias and Kolaitis](https://arxiv.org/abs/2009.09488)). The contribution
evaluated here is the causal action-prefix interface, this exact release
formulation, and the independently verifiable utility gap. Neither
general-purpose faster synthesis nor novelty over every probabilistic
hyperproperty formalism has been established.
