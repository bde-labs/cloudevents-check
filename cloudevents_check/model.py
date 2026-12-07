from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


def sanitize_utf8(value: str) -> str:
    return value.encode('utf-8', errors='backslashreplace').decode('utf-8')


@dataclass
class Finding:
    severity: str
    code: str
    location: str
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return dict(severity=self.severity, code=self.code, location=self.location, message=self.message)


@dataclass
class CheckReport:
    mode: str
    event_count: int
    findings: List[Finding]

    @property
    def error_count(self) -> int:
        return sum(f.severity == 'error' for f in self.findings)

    @property
    def warning_count(self) -> int:
        return sum(f.severity == 'warning' for f in self.findings)

    @property
    def ok(self) -> bool:
        return self.error_count == 0

    def to_dict(self) -> Dict[str, Any]:
        return dict(ok=self.ok, mode=self.mode, eventCount=self.event_count, errorCount=self.error_count,
                    warningCount=self.warning_count, findings=[f.to_dict() for f in self.findings])


def build_report(mode: str, event_count: int, findings: List[Finding]) -> CheckReport:
    for f in findings:
        f.location, f.message = sanitize_utf8(f.location), sanitize_utf8(f.message)
    findings.sort(key=lambda f: (f.location, 0 if f.severity == 'error' else 1, f.code, f.message))
    return CheckReport(mode, event_count, findings)
