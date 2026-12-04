import pytest

from noticer_core.receipt_glue_tokens import LocalPlan
from noticer_core.receipt_sparse_update import expand


def test_active_column_is_not_silently_added_a_second_time():
    silence = LocalPlan((), (), False)
    with pytest.raises(ValueError, match="dual"):
        expand(((silence,),), ((silence,),))
