"""Index a nonempty history subset without accepting ambiguous aliases."""


def checked_subset(size: int, indices: tuple[int, ...]) -> tuple[int, ...]:
    if type(size) is not int or not 1 <= size <= 8:
        raise ValueError("invalid universe size")
    if not isinstance(indices, tuple) or not indices or any(
        type(index) is not int or not 0 <= index < size for index in indices
    ):
        raise ValueError("invalid history index")
    if indices != tuple(sorted(set(indices))):
        raise ValueError("history indices must be sorted and unique")
    return indices
