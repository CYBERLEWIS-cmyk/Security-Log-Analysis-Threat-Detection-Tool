from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class Event:
    """Normalized log event."""

    timestamp: datetime
    host: str
    program: str
    raw: str

    # Common fields (best-effort)
    action: str  # e.g., "ssh_fail", "ssh_success", "sudo", "unknown"
    username: Optional[str] = None
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    auth_method: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EvidenceItem:
    timestamp: datetime
    message: str


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    severity: str  # Low/Medium/High
    summary: str
    recommendation: str
    evidence: List[EvidenceItem]
    tags: List[str] = field(default_factory=list)
    impacted_entities: Dict[str, List[str]] = field(default_factory=dict)
    mitre: List[Dict[str, str]] = field(default_factory=list)


@dataclass
class AnalysisResult:
    events: List[Event]
    findings: List[Finding]
    stats: Dict[str, Any]
