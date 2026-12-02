from noticer_core.receipt_glue_lp import program_for
from noticer_core.receipt_glue_tokens import LocalPlan
from noticer_core.receipt_glue_tree import Link


def test_uses_local_terms_and_a_single_normalizing_row():
    case = ((LocalPlan((), (), False),),) * 3
    problem, labels = program_for(case, (Link(0, 1, 1), Link(1, 2, 1)))
    assert len(problem.rows[0]) == 4
    assert problem.rows[-1] == (0, 1, 0, 0)
    assert len(labels) == 4
