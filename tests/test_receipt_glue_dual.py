from noticer_core.receipt_glue_dual import extract
from noticer_core.receipt_glue_lp import program_for
from noticer_core.receipt_glue_primal import local_laws
from noticer_core.receipt_glue_tokens import LocalPlan
from noticer_core.receipt_glue_tree import Link
from noticer_core.receipt_tri_simplex import optimize


def test_the_dual_history_weights_form_a_distribution():
    rows = ((LocalPlan((), (), True),),) * 2
    lp, labels = program_for(rows, (Link(0, 1, 1),))
    answer = optimize(lp, 100)
    proof = extract(local_laws(rows, answer), labels, answer)
    assert proof.value == 1 and sum(proof.weights) == 1
