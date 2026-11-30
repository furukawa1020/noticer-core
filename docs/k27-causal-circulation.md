# One private draw, two causal trajectories, one observed distribution

K25 and K26 permit a trusted planner to know a private history before it
chooses the plan. Here a plan can depend only on the current and earlier
private readiness, as well as on the private draw. Until the two readiness
prefixes diverge, a deterministic strategy must make the same decisions.
After private inputs diverge, the two branches have different private memory.
This describes exactly the deterministic path pairs on the admitted
two-history class; no behavior on other inputs is certified.

For each path pair, form a directed edge from its left observed trace to its
right observed trace. A probability law over such edges gives equal trace
distributions if and only if the probability flow conserves mass at every
vertex. Any finite nonnegative circulation splits into simple cycles;
normalizing each cycle produces a feasible randomized policy law. Requiring
equal traces for every individual seed instead restricts the graph to
self-loops. The restriction can lower deadline utility.

The lower witness replays the actual causal plan mixture. For an upper
witness, pick a probability q on the left history and a potential H on
traces so every legal edge u to v satisfies:

```text
q * success_left + (1-q) * success_right + H(u) - H(v) <= V.
```

The H terms cancel under any balanced law, so the worst-history value is
at most V. The checker enumerates path pairs independently of the cycle
catalog, and rejects a candidate missing any legal trace or violating any
inequality. The optimizer is not part of the proof. This is a two-history
model and does not prove a graph-cycle reduction for larger classes.
