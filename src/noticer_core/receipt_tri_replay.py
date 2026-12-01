"""Check a lower witness directly against plans and the three histograms."""

from fractions import Fraction

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_tri_causality import joint_causal
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.receipt_tri_edges import make_edge
from noticer_core.receipt_tri_witness import Law
from noticer_core.slot_mix_probability import is_distribution


def lower_value(game: TripleGame, observer: Observer, law: Law) -> Fraction:
    """Replay every seed and test equality without reading LP decisions."""
    if not is_distribution(tuple(weight for _, weight in law), len(law)):
        raise ValueError("invalid probability law")
    traces: list[dict[Trace, Fraction]] = [{}, {}, {}]
    outcomes = [Fraction(), Fraction(), Fraction()]
    for plans, mass in law:
        if not joint_causal(game, plans):
            raise ValueError("noncausal or unavailable plan")
        edge = make_edge(game, observer, plans)
        if not mass:
            continue
        for i, receipt in enumerate(edge.traces):
            traces[i][receipt] = traces[i].get(receipt, Fraction()) + mass
            outcomes[i] += mass * bool(edge.mask & (1 << i))
    if not traces[0] == traces[1] == traces[2]:
        raise ValueError("different receipt laws")
    return min(outcomes)
