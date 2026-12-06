"""Generic ordered named registry for extensible plugins (e.g. DemoOp handlers)."""

from __future__ import annotations

from typing import Generic, Iterator, TypeVar

T = TypeVar("T")


class NamedRegistry(Generic[T]):
    """Ordered name -> object registry supporting clean lookup, registration, and teardown."""

    def __init__(self, label: str = "item") -> None:
        self._label = label
        self._entries: dict[str, T] = {}

    def register(self, name: str, item: T, *, replace: bool = False) -> T:
        key = str(name or "").strip()
        if not key:
            raise ValueError(f"{self._label} name must not be empty")
        if key in self._entries and not replace:
            raise ValueError(f"Duplicate {self._label} registration for {key!r}")
        self._entries[key] = item
        return item

    def unregister(self, name: str) -> T | None:
        return self._entries.pop(str(name or "").strip(), None)

    def get(self, name: str) -> T | None:
        return self._entries.get(str(name or "").strip())

    def require(self, name: str) -> T:
        key = str(name or "").strip()
        if key not in self._entries:
            raise KeyError(f"Unknown {self._label}: {name!r}")
        return self._entries[key]

    def names(self) -> tuple[str, ...]:
        return tuple(self._entries.keys())

    def items(self) -> list[tuple[str, T]]:
        return list(self._entries.items())

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._entries

    def __iter__(self) -> Iterator[str]:
        return iter(self._entries)

    def __len__(self) -> int:
        return len(self._entries)
