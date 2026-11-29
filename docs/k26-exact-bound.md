# A checkable bound for one common receipt distribution

Fix identical public authorization, capacity, slots, deadlines, and receipt
roles. Only private history-specific eligibility changes. A trusted planner
already knows the private history and can withhold actions. An observer sees a
fixed projection of declared receipt events (and optionally a failure bit).

For each admitted history h, a trace t is either feasible or impossible.
A common trace distribution can put mass only on the intersection of the
feasible trace sets. Let C[h,t] be 1 when an eligible complete delivery plan
has the trace, and 0 when every plan with that trace is partial. For a fixed
trace law, the planner may choose a complete witness whenever one exists.
The exact worst-history value is therefore the maximum, over this common
law, of the minimum row score of the binary matrix C.

The lower witness replays a plan law on each history, checks exact equality
of all unconditional trace histograms, and takes the least full-delivery
mass. A separate checker independently enumerates valid assignments.
For a distribution q on histories it computes the largest column score
under q. Every common law has worst row score at most its q-weighted mean,
which in turn is at most that largest column score. A matching lower witness
proves optimality without checking the optimizer's pivot decisions.
Histories with zero q weight still constrain the common alphabet.

This is exact equality, not k-history approximate total variation or an
online policy with unknown private/public futures. A chain of equalities
between the *same fixed mechanism's* pair distributions still implies global
equality. The demonstrated gap is instead between choosing a different
mechanism per subset and requiring one mechanism for the whole class.
