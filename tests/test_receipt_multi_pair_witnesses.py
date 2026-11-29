from itertools import combinations

from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_fixture import VISIBLE
from noticer_core.receipt_multi_replay import replay_law
from noticer_core.receipt_multi_solve import solve_multi
from noticer_core.receipt_multi_support_gap import support_gap


def test_pair_certificates_cannot_be_assembled_into_one_identical_trace_law():
    full = support_gap()
    observed = []
    for left, right in combinations(full.worlds, 2):
        subset = MultiProblem((left, right), full.recipients)
        answer = solve_multi(subset, VISIBLE)
        assert answer.certificate is not None and answer.certificate.value == 1
        law, _ = replay_law(subset, VISIBLE, 0, answer.certificate.laws[0])
        observed.append(set(law))
    assert len(observed) == 3 and not set.intersection(*observed)
