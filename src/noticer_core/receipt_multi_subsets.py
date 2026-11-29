"""Audit proper subsets without reusing their incompatible policy decisions."""

from fractions import Fraction
from itertools import combinations

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_solve import solve_multi


def subset_values(
    game: MultiProblem, observer: Observer, keep: int
) -> dict[tuple[int, ...], Fraction]:
    """Values are per-subset, not a composable certificate."""
    if type(keep) is not int or not 2 <= keep <= len(game.worlds):
        raise ValueError("invalid subset size")
    output = {}
    for subset in combinations(range(len(game.worlds)), keep):
        sample = MultiProblem(tuple(game.worlds[i] for i in subset), game.recipients)
        result = solve_multi(sample, observer)
        if result.certificate is None:
            raise RuntimeError("incomplete subset evaluation")
        output[subset] = result.certificate.value
    return output
