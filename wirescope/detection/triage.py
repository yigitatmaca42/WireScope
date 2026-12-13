"""Rank hosts by the findings attached to them, so an analyst knows where
to start. The score is a simple, documented sum - it orders attention, it
does not say a host is compromised."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from wirescope.models import Finding, Severity

SEVERITY_POINTS: dict[Severity, float] = {
    Severity.HIGH: 10.0,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.0,
    Severity.INFO: 0.5,
}
_ORDER = [Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


@dataclass
class HostTriage:
    ip: str
    score: float = 0.0
    finding_count: int = 0
    top_severity: Severity = Severity.INFO
    titles: list[str] = field(default_factory=list)
    mitre_attack: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "score": round(self.score, 1),
            "finding_count": self.finding_count,
            "top_severity": self.top_severity.value,
            "titles": list(self.titles),
            "mitre_attack": list(self.mitre_attack),
        }


def rank_hosts(findings: list[Finding], limit: int | None = None) -> list[HostTriage]:
    """Hosts that appear as ``Finding.host``, most points first. Findings
    without a host (capture-wide ones such as 'Plaintext HTTP traffic') do
    not count towards any host."""
    by_host: dict[str, HostTriage] = {}
    for f in findings:
        if not f.host:
            continue
        entry = by_host.setdefault(f.host, HostTriage(ip=f.host))
        entry.score += SEVERITY_POINTS[f.severity]
        entry.finding_count += 1
        if _ORDER.index(f.severity) < _ORDER.index(entry.top_severity):
            entry.top_severity = f.severity
        if f.title not in entry.titles:
            entry.titles.append(f.title)
        for technique in f.mitre_attack:
            if technique not in entry.mitre_attack:
                entry.mitre_attack.append(technique)
    ranked = sorted(by_host.values(), key=lambda h: (-h.score, _ORDER.index(h.top_severity), h.ip))
    return ranked[:limit] if limit is not None else ranked
