# When pairwise receipt certificates compose

## Abstract

Consider a finite family of private readiness histories, a fixed public
contract, and a trusted scheduler that observes readiness only as it is
revealed. Exact equality of receipt distributions for each independently
optimized pair does not imply that a single causal mechanism can attain
the same worst-history deadline guarantee. We identify the missing
interface: the distribution of the actions taken during the histories'
indistinguishable prefix. Agreement on these prefix distributions is
necessary and sufficient to realize prescribed per-history plan laws.
A spanning tree with the right connectivity uses only n - 1 pair interfaces.
The theorem yields an equivalent linear program over local plan laws,
without a variable for every global tuple of plans.

## 1. Model and notation

Let H be a public finite class of n >= 2 possible histories, over a common
finite horizon T. History i has a fixed exogenous local observation word
o_i. At slot t (numbered from zero), the scheduler sees its own local
observation prefix through t and remembers its own previous decisions.
The admitted class is known to the scheduler, but the actual history
and its future observations are not. Private randomization is independent
of the selected history. Public inputs that vary within the class must be
included in the scheduler's observation word, and in the receipt trace if
visible to the declared observer.

Let P_i be the finite set of legal local plans in history i. A plan includes
one decision per slot, including explicit waits, and may miss deadlines.
Let R_i(p) denote the full modeled observer trace and U_i(p) in [0, 1]
its utility (in K28 this is the indicator of complete on-time delivery).
All receipt laws below are unconditional, so failure and silence are not
filtered out. Observations do not depend on previous actions in this model.

Let L_ij be the length of the longest common prefix of o_i and o_j. Two
deterministic local plans are compatible when their first L_ij decisions
are identical. This includes the decision at the last slot whose current
observation is still identical. Identical observation words require
identical decisions for the full horizon. A tuple of local plans is
implementable by one deterministic causal strategy if and only if every
pair in it is compatible: label the observation trie by the common decision
at each node. Conversely, each deterministic strategy labels this trie.

A randomized mechanism can be viewed as drawing a deterministic strategy
before it sees the history and then following it. This representation
also covers sampling coins during execution: fix the complete private
random tape first and let it determine actions at reachable nodes.

## 2. Prefix-gluing theorem

Let m_i be a distribution on P_i. Write m_i restricted to l for the
pushforward of m_i under the first l decisions of a plan. A spanning tree
G on H is **prefix-connected** if, for every observation prefix, the
histories having that prefix induce a connected subtree, ignoring empty
classes. Such a tree always exists: sort the complete observation words
lexicographically (break ties arbitrarily) and connect consecutive
histories in a path. Histories with any given prefix are consecutive.

**Theorem.** For a prefix-connected spanning tree G and a target utility
u, the following are equivalent.

1. There exists one randomized causal mechanism on H whose local plan laws
   are m_i, whose receipt trace law is the same in every history, and whose
   expected utility is at least u in every history.
2. The expected utility under every m_i is at least u, and on every edge
   (i, j) of G both equalities hold:
   - m_i restricted to L_ij equals m_j restricted to L_ij;
   - the receipt pushforwards of m_i and m_j are equal.

The first equality alone characterizes causal realizability of the
prescribed plan laws, without requiring privacy or a utility threshold.

**Proof.** Fix a seed of a causal mechanism. Its plans agree through any
shared observation prefix, so averaging the seeds gives prefix agreement.
The other conditions are inherited by the local laws.

Conversely, take histories i and j with a common prefix of length l.
Their path in G stays within that prefix class. Along every edge of the
path, L_ab >= l, so marginalizing the edge equality to length l and using
transitivity gives the same length-l action-prefix law for i and j.

At observation depth d >= 1, and after own actions a of length d - 1,
define the next-action randomization by conditioning the common
length-d action-prefix law at that observation node on its prefix a.
The conditional is independent of the representative history, by the
preceding argument. A zero-mass prefix can be assigned any legal fallback
when one exists; choices outside the positive-probability admitted
histories do not affect the construction. Induction on d shows that the
resulting mechanism realizes m_i in each history. Equivalently, draw
private randomness for those conditional choices up front, independently
of the actual history. Receipt equality propagates along the tree because
the same m_i is used on every edge incident to i, and the per-history
utilities are preserved. QED.

An equivalent pair-certificate formulation is useful for audits. Each tree
edge supplies a joint distribution on legal compatible pairs of plans,
with equal receipt pushforwards and utility at least u at both endpoints.
The edge certificates compose **if their full local plan marginals at each
shared endpoint are the same**. Conversely a global mechanism induces such
certificates. For given local laws satisfying prefix agreement, the
required pair coupling exists: first draw their common action prefix,
then condition each local plan law on that prefix. Agreement merely on
the endpoint's observed receipt marginal is not enough.

### A smaller exact formulation

Place one nonnegative variable on each plan in each P_i. Require each
local law to sum to one, place the two pushforward equalities on each
tree edge, and constrain the common objective variable u by every
history's expected utility. This is an exact linear program with
sum_i |P_i| plan-mass variables and n - 1 pair interfaces. It does not
need a variable for each deterministic joint plan tuple. A lower
certificate can give the local laws and their pushforward equalities;
the conditional construction above gives the online mechanism.
Enumerating a single P_i can still be expensive. This is a formulation
and proof, not a measured speedup or a claim about unbounded inputs.

## 3. When independently optimized pairs really are sufficient

**Corollary (fixed shared decisions and interval traces, utility one).**
Suppose all histories use a fixed decision template on every observation
prefix shared by two or more histories. Restrict the local plan sets to
that template. Treat utility as a binary completion indicator, and let
S_i be the set of complete-plan receipt traces in history i. If the S_i
are intervals in one common finite total order of traces, then every
pair admits a private mechanism with utility one if and only if the
full class does.

Indeed, the template makes causality automatic for every tuple of
admitted plans. Utility one requires the common receipt law to be
supported in the intersection of the respective S_i. A finite family
of intervals has nonempty total intersection if its members intersect
pairwise: the largest lower endpoint cannot exceed the smallest upper
endpoint, by applying pairwise intersection to the intervals attaining
those endpoints. Choose one full plan per history realizing that common
trace. The same corollary applies if all histories are distinguishable
before the first decision, so no template on shared decisions is needed.
This corollary is for utility one; it is not a claim for arbitrary
thresholds or arbitrary subsets of trace labels.

## 4. Counterexample: the causal and privacy constraints interact

Use slots 0, 1, 2 with capacity one per slot and three unit actions a, b, c
due by slot 2. Only the receipt of a is visible, not the completion status.
Its eligible slots are {1, 2} in every history. Eligibility of the other
two actions is:

| History | b | c |
| --- | --- | --- |
| A | {0, 1} | {0, 2} |
| B | {0, 2} | {0, 1} |
| C | {0, 1} | {0, 1} |

The readiness observations are the same at slot 0 and distinguish the
histories at slot 1. In pair AB, flip a fair coin to send b or c first;
the two histories swap the visible receipt slots and both finish.
In pair AC, send c first and a at slot 2. In pair BC, send b first and
a at slot 2. Thus all pairs attain one. In particular, AC and BC have
the same observed receipt law (slot 2 with probability one), yet their
marginals at C disagree on the first decision.

For the full class, let x be the common probability of receipt at slot 1.
Given a fixed seed, there can be at most one full slot-2 receipt across
A and B: A requires c first for that outcome; B requires b first, and the
first decisions coincide. The sum of their probabilities of full slot-1
receipts is at most 2x. Therefore at least one has utility at most
1/2 + x. C can finish only with a slot-2 receipt, so its utility is at most
1 - x. The overall utility is at most min(1/2 + x, 1 - x) <= 3/4.
This argument allows silence and arbitrary partial plans.

The following four equally likely seeds attain the bound. Entries are
the actions sent in slots (0, 1, 2); "-" denotes waiting.

| Seed | A | B | C |
| --- | --- | --- | --- |
| 1 | (b, a, c) | (b, c, a) | (b, a, -) |
| 2 | (b, -, a) | (b, c, a) | (b, c, a) |
| 3 | (c, b, a) | (c, a, b) | (c, b, a) |
| 4 | (c, b, a) | (c, -, a) | (c, b, a) |

Every row agrees on its first action. Each history has three full
deliveries and the same receipt law, assigning 1/4 to slot 1 and 3/4 to
slot 2. Without privacy, seed 3 already succeeds in all three histories.
With foresight, each history can choose a full plan with receipt at slot 2.
Thus neither constraint alone causes the gap. This analytic example
matches the independently checked K28 result in
[k28-study-results.md](k28-study-results.md).

## 5. Same receipt law alone is insufficient at every pair

The obstruction is not limited to pairs choosing different visible laws.
For each n >= 3, take n histories indexed by i, n hidden unit actions
b_1 through b_n, and one visible action a. Each slot has capacity one.
In every history all hidden actions are ready at slot 0. At slot 1 in
history i, only b_i is ready. At slots 2 through n - 1, every hidden action
except b_i is ready. The visible action a has only slot n. All actions
have deadline n, and the observer sees only a's receipt.

For any proper subset of histories, send b_j at slot 0 for a missing
history j. In every retained history i, send b_i at slot 1 and put the
remaining hidden actions in slots 2 through n - 1. Always send a at
slot n. The slot-1 readiness identifies history i, so the continuations
are causal. Every proper subset attains one with the **same deterministic
receipt law**. In the full class, every seed sends the same first action
in all histories. If it sends b_i, history i cannot fill its slot 1 and
misses a hidden action; if it waits, all histories miss. Hence average
utility over the n histories, and therefore worst-history utility, is at
most (n - 1)/n. Choose the first hidden action uniformly and always send
a at slot n, including in the failing history. This has the same
deterministic visible receipt law and attains (n - 1)/n. This family
isolates the causal obstruction; unlike Section 4, removing privacy
does not remove its gap.

## 6. Scope and related work

The probability gluing principle on acyclic schemas is classical; see
[Atserias and Kolaitis, Consistency, Acyclicity, and Positive Semirings](https://arxiv.org/abs/2009.09488).
The contribution here is the choice of the action-prefix interface for
this release model, its exact formulation, and the deadline separations.
For probabilistic hyperproperty synthesis under structural constraints, see
[Deductive Controller Synthesis for Probabilistic Hyperproperties](https://arxiv.org/abs/2307.04503).
No claim is made that this model is outside the expressive power of prior
formalisms. The finite examples are synthetic; the theorem does not cover
endogenous or adaptive observations, undisclosed observer metadata, or an
observer learning the private seed. It is a mathematical proof, not a
machine-checked proof or evidence of privacy on a deployed service.
