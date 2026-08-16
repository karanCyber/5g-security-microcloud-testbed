"""Shared data model for the harness: targets, findings, and reports."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable


class Status(str, Enum):
    PASS = "pass"        # control appears satisfied
    FAIL = "fail"        # weakness detected
    WARN = "warn"        # inconclusive / needs review
    SKIP = "skip"        # not applicable to this target


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# Ordering used for report sorting (most severe first).
SEVERITY_RANK = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


@dataclass
class ControlRef:
    framework: str   # e.g. "NIST SP 800-53"
    control: str     # e.g. "SC-8"
    title: str       # human-readable control name


@dataclass
class Finding:
    test_id: str
    title: str
    status: Status
    severity: Severity
    evidence: str
    remediation: str
    controls: list[ControlRef] = field(default_factory=list)
    duration_s: float = 0.0

    @property
    def failed(self) -> bool:
        return self.status == Status.FAIL


@dataclass
class Target:
    """Where the harness points. `host == 'mock'` selects the in-process fake."""
    host: str
    is_mock: bool = False

    @classmethod
    def parse(cls, value: str) -> "Target":
        return cls(host=value, is_mock=(value.strip().lower() == "mock"))


@dataclass
class TestCase:
    id: str
    title: str
    fn: Callable[["Target"], Finding]

    def run(self, target: Target) -> Finding:
        start = time.perf_counter()
        finding = self.fn(target)
        finding.duration_s = round(time.perf_counter() - start, 4)
        return finding
