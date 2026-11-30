from fractions import Fraction

from noticer_core.receipt_online_fixtures import SINGLE, swapped_traces
from noticer_core.receipt_online_solve import solve_online


def test_balanced_trace_swaps_outperform_every_seedwise_optimum():
    game = swapped_traces()
    law = solve_online(game, SINGLE)
    seedwise = solve_online(game, SINGLE, seedwise=True)
    assert law.certificate is not None and law.certificate.value == 1
    assert seedwise.certificate is not None and seedwise.certificate.value == Fraction(1, 2)
