from fractions import Fraction

from noticer_core.receipt_limit_contract import ReceiptProblem
from noticer_core.receipt_limit_solve import solve_receipts
from noticer_core.receipt_multi_fixture import VISIBLE, missing_one
from noticer_core.receipt_multi_subsets import subset_values


def test_all_pairs_attain_one_and_agree_with_the_two_history_model():
    game = missing_one()
    result = subset_values(game, VISIBLE, 2)
    assert len(result) == 3 and set(result.values()) == {1}
    for i, j in result:
        pair = ReceiptProblem((game.worlds[i], game.worlds[j]), game.recipients)
        prior = solve_receipts(pair, VISIBLE, Fraction())
        assert prior.certificate is not None and prior.certificate.value == result[i, j]
