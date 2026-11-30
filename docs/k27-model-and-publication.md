# What the causal receipt demonstration observes

Publishing the synthetic examples makes them reproducible; it does not
turn them into measurements of any deployed service. In this model the two
histories have fixed public commitments and the scheduler cannot change
the environment's readiness tape. The observer's visibility is explicitly
limited to declared receipt events or the modeled failure flag.

Do not infer a real privacy claim if the seed is public, if the observer
sees retry frames, or if some omitted metadata reveals the private choice.
The two-path model also does not certify multiple future input sequences or
arbitrary adaptive failures. It separates an exact causal distribution claim
from the stronger seed-by-seed restriction. That scope, not novelty priority
or general scheduling superiority, is the contribution of this example.
