"""Accept exactly matching replay, common trace law and weighted upper bound."""

from fractions import Fraction

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_construct import MultiCertificate
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_replay import replay_law
from noticer_core.receipt_multi_upper import independent_upper
from noticer_core.slot_mix_probability import is_distribution


def verify_certificate(
    game: MultiProblem, observer: Observer, cert: MultiCertificate, max_steps: int
) -> bool:
    """Verify lower and upper evidence independently of the optimizer."""
    if (
        type(cert.value) is not Fraction or not 0 <= cert.value <= 1
        or type(cert.laws) is not tuple or len(cert.laws) != len(game.worlds)
        or not is_distribution(cert.world_weights, len(game.worlds))
    ):
        return False
    try:
        samples = [replay_law(game, observer, i, law) for i, law in enumerate(cert.laws)]
    except (ValueError, TypeError):
        return False
    return (
        all(law == samples[0][0] for law, _ in samples)
        and min(success for _, success in samples) == cert.value
        and independent_upper(game, observer, cert.world_weights, max_steps) == cert.value
    )
