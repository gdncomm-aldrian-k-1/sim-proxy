"""Load-time errors: every one names the place in the JSON it came from."""

from typing import AbstractSet, Mapping


class ConfigurationError(ValueError):
    def __init__(self, location: str, message: str) -> None:
        super().__init__(f"{location}: {message}")
        self.location = location
        self.message = message


def reject_unknown_keys(mapping: Mapping[str, object], allowed_keys: AbstractSet[str], location: str) -> None:
    unknown_keys = sorted(set(mapping) - set(allowed_keys))
    if unknown_keys:
        raise ConfigurationError(
            location, f"unknown key(s) {', '.join(repr(key) for key in unknown_keys)}; allowed: {', '.join(sorted(allowed_keys))}"
        )
