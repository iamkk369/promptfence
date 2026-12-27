"""Deeply immutable JSON-like containers for policy models.

The containers deliberately subclass dict/list so they remain practical for
validation and serialization, but every mutating operation raises.  Only
JSON-compatible values are accepted.
"""

from typing import Any


class ImmutableStructureError(TypeError):
    """Raised when code attempts to mutate a frozen policy structure."""


def _forbidden(*_args: Any, **_kwargs: Any) -> None:
    raise ImmutableStructureError("Immutable policy structure cannot be modified.")


class FrozenDict(dict):
    """A dictionary that rejects mutation after construction."""

    def __setitem__(self, key: Any, value: Any) -> None:
        _forbidden()

    def __delitem__(self, key: Any) -> None:
        _forbidden()

    def update(self, *args: Any, **kwargs: Any) -> None:
        _forbidden()

    def pop(self, *args: Any, **kwargs: Any) -> None:
        _forbidden()

    def popitem(self) -> None:
        _forbidden()

    def clear(self) -> None:
        _forbidden()

    def setdefault(self, key: Any, default: Any = None) -> None:
        _forbidden()

    def __ior__(self, other: Any) -> "FrozenDict":
        _forbidden()

    def copy(self) -> "FrozenDict":
        return FrozenDict(self)

    @classmethod
    def fromkeys(cls, iterable: Any, value: Any = None) -> "FrozenDict":
        return cls({key: value for key in iterable})


class FrozenList(list):
    """A list that rejects mutation after construction."""

    def __setitem__(self, key: Any, value: Any) -> None:
        _forbidden()

    def __delitem__(self, key: Any) -> None:
        _forbidden()

    def __iadd__(self, values: Any) -> "FrozenList":
        _forbidden()

    def append(self, value: Any) -> None:
        _forbidden()

    def extend(self, values: Any) -> None:
        _forbidden()

    def insert(self, index: Any, value: Any) -> None:
        _forbidden()

    def pop(self, index: Any = -1) -> None:
        _forbidden()

    def remove(self, value: Any) -> None:
        _forbidden()

    def clear(self) -> None:
        _forbidden()

    def sort(self, *args: Any, **kwargs: Any) -> None:
        _forbidden()

    def reverse(self) -> None:
        _forbidden()

    def copy(self) -> "FrozenList":
        return FrozenList(self)


def freeze_json(value: Any) -> Any:
    """Return a deep immutable version of a JSON-compatible value.

    Dictionaries become FrozenDict, lists become FrozenList, and JSON scalar
    values are returned unchanged.  Unsupported types raise
    ImmutableStructureError.
    """

    if isinstance(value, (FrozenDict, FrozenList)):
        return value
    if isinstance(value, dict):
        frozen: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ImmutableStructureError("Mapping keys must be strings.")
            frozen[key] = freeze_json(item)
        return FrozenDict(frozen)
    if isinstance(value, list):
        return FrozenList(freeze_json(item) for item in value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise ImmutableStructureError("Only JSON-compatible values are allowed.")


def payload_size(value: Any) -> int:
    """Return a conservative character-based size for a JSON-like value."""

    if isinstance(value, dict):
        return sum(len(str(key)) + payload_size(item) + 2 for key, item in value.items())
    if isinstance(value, list):
        return sum(payload_size(item) + 2 for item in value)
    if isinstance(value, str):
        return len(value)
    if value is None or isinstance(value, (bool, int, float)):
        return 10
    return 0
