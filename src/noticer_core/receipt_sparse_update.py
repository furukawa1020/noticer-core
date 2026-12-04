"""Append previously absent local plans without mutating the master state."""

from noticer_core.receipt_sparse_seed import ColumnSets


def expand(active: ColumnSets, new: ColumnSets) -> ColumnSets:
    """An active column violating its master's dual is an internal disagreement."""
    output = []
    for current, candidates in zip(active, new, strict=True):
        existing = {plan.schedule for plan in current}
        if any(plan.schedule in existing for plan in candidates):
            raise ValueError("active column disagrees with restricted dual")
        output.append((*current, *candidates))
    return tuple(output)
