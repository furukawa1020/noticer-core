"""Check upper support and minimality without synthesis or LP optimization."""

from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_support_evidence import OmissionWitness, SupportEvidence
from noticer_core.receipt_support_joint_upper import joint_upper
from noticer_core.receipt_support_restrict import subset_attained
from noticer_core.receipt_support_shape import recognize
from noticer_core.receipt_support_subsets import MAX_SUBSETS, antichain, universe
from noticer_core.receipt_support_upper import first_choice_upper
from noticer_core.receipt_support_view import sees_hidden


def verify_support(game: GlueGame, proof: SupportEvidence, budget: int = MAX_SUBSETS) -> bool:
    """Cover every subset by a checked tight core or a checked strict witness."""
    if type(proof) is not SupportEvidence or type(proof.value) is not Fraction:
        return False
    if not 0 <= proof.value <= 1 or type(proof.weaker) is not tuple:
        return False
    if any(type(w) is not OmissionWitness for w in proof.weaker):
        return False
    try:
        shape = recognize(game)
        size = len(shape.blocked)
        scopes = universe(size, budget)
        cores = antichain(size, proof.cores)
        rows = tuple(w.indices for w in proof.weaker)
        weaker = antichain(size, rows) if rows else ()
        observed = sees_hidden(game.observer)
        for core in cores:
            kinds = frozenset(shape.blocked[i] for i in core)
            upper = joint_upper(kinds) if observed else first_choice_upper(shape.end, kinds)
            if upper != proof.value:
                return False
        if subset_attained(game, tuple(range(size)), proof.laws) != proof.value:
            return False
        if any(subset_attained(game, w.indices, w.laws) <= proof.value for w in proof.weaker):
            return False
        for scope in map(frozenset, scopes):
            has_core = any(core <= scope for core in cores)
            has_witness = any(scope <= witness for witness in weaker)
            if has_core == has_witness:
                return False
    except (AttributeError, IndexError, TypeError, ValueError):
        return False
    return True
