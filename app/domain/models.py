from __future__ import annotations

from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from hashlib import sha256
from typing import Any
from uuid import uuid4


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class GateDecision(str, Enum):
    PASS = "pass"
    BLOCK = "block"
    MANUAL_REVIEW = "manual_review"


class SufficiencyLevel(str, Enum):
    SUFFICIENT = "sufficient"
    PARTIAL = "partial"
    INSUFFICIENT = "insufficient"


class AgentStatus(str, Enum):
    SUCCESS = "success"
    FAILED = "failed"
    SKIPPED = "skipped"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def stable_hash(value: Any) -> str:
    if is_dataclass(value):
        value = asdict(value)
    encoded = repr(value).encode("utf-8", errors="replace")
    return sha256(encoded).hexdigest()


@dataclass(slots=True)
class ReviewRequest:
    repo: str
    pr_number: int
    commit_sha: str
    author: str
    pr_title: str
    pr_description: str
    diff: str
    requirements: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Redaction:
    kind: str
    original_hash: str
    replacement: str


@dataclass(slots=True)
class ComplianceEvidencePack:
    audit_id: str
    input_hash: str
    sanitized_description: str
    sanitized_diff: str
    redactions: list[Redaction]
    permissions: dict[str, bool]
    policy_version: str
    created_at: str = field(default_factory=utc_now)


@dataclass(slots=True)
class EvidenceItem:
    id: str
    source: str
    kind: str
    content_hash: str
    summary: str


@dataclass(slots=True)
class EvidencePack:
    id: str
    audit_id: str
    sufficiency: SufficiencyLevel
    items: list[EvidenceItem]
    missing_evidence: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Finding:
    id: str
    title: str
    severity: Severity
    category: str
    message: str
    file_path: str | None = None
    line: int | None = None
    confidence: float = 0.5
    tool: str | None = None
    rule_id: str | None = None
    cwe: str | None = None
    evidence_refs: list[str] = field(default_factory=list)
    fingerprint: str | None = None

    def with_fingerprint(self) -> "Finding":
        if self.fingerprint:
            return self
        material = {
            "title": self.title,
            "category": self.category,
            "file_path": self.file_path,
            "line": self.line,
            "tool": self.tool,
            "rule_id": self.rule_id,
            "cwe": self.cwe,
        }
        self.fingerprint = stable_hash(material)[:16]
        return self


@dataclass(slots=True)
class AgentResult:
    agent_name: str
    version: str
    status: AgentStatus
    summary: str
    findings: list[Finding]
    evidence_refs: list[str]
    input_hash: str
    output_hash: str | None = None

    def finalize(self) -> "AgentResult":
        for finding in self.findings:
            finding.with_fingerprint()
        self.output_hash = stable_hash(
            {
                "agent_name": self.agent_name,
                "version": self.version,
                "status": self.status.value,
                "summary": self.summary,
                "findings": [asdict(f) for f in self.findings],
                "evidence_refs": self.evidence_refs,
                "input_hash": self.input_hash,
            }
        )
        return self


@dataclass(slots=True)
class GateResult:
    decision: GateDecision
    risk_score: int
    reasons: list[str]
    finding_count: int
    high_risk_count: int
    manual_review_count: int


@dataclass(slots=True)
class AuditEvent:
    audit_id: str
    stage: str
    kind: str
    actor: str
    input_hash: str | None = None
    output_hash: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: uuid4().hex)
    created_at: str = field(default_factory=utc_now)


@dataclass(slots=True)
class ReviewResponse:
    audit_id: str
    gate: GateResult
    evidence_pack: EvidencePack
    agent_results: list[AgentResult]
    sarif: dict[str, Any]
    markdown_report: str


def to_dict(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        return {k: to_dict(v) for k, v in asdict(value).items()}
    if isinstance(value, list):
        return [to_dict(item) for item in value]
    if isinstance(value, dict):
        return {k: to_dict(v) for k, v in value.items()}
    return value
