"""Test-case registry. Importing this package registers all test cases."""
from __future__ import annotations

from core.model import TestCase

_REGISTRY: dict[str, TestCase] = {}


def register(tc: TestCase) -> TestCase:
    _REGISTRY[tc.id] = tc
    return tc


def get(test_id: str) -> TestCase:
    return _REGISTRY[test_id]


def all_ids() -> list[str]:
    return sorted(_REGISTRY)


# Import case modules for their side-effect of registering.
from . import cases  # noqa: E402,F401
