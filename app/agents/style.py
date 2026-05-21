from __future__ import annotations

from app.agents.base import ReviewAgent
from app.domain.models import (
    AgentResult,
    AgentStatus,
    EvidencePack,
    Finding,
    ReviewRequest,
    Severity,
    stable_hash,
)


class CodingStyleAgent(ReviewAgent):
    name = "coding_style"

    def run(self, request: ReviewRequest, evidence_pack: EvidencePack) -> AgentResult:
        findings: list[Finding] = []
        if "print(" in request.diff:
            findings.append(
                Finding(
                    id="STYLE-PRINT-001",
                    title="疑似调试输出残留",
                    severity=Severity.LOW,
                    category="style",
                    message="diff 中包含 print 调试输出，建议替换为结构化日志或删除。",
                    confidence=0.7,
                    tool="flake8",
                    rule_id="T201",
                    evidence_refs=["ev-diff"],
                )
            )
        return AgentResult(
            agent_name=self.name,
            version=self.version,
            status=AgentStatus.SUCCESS,
            summary="编码规范占位检查完成。",
            findings=findings,
            evidence_refs=[item.id for item in evidence_pack.items],
            input_hash=stable_hash({"request": request, "evidence": evidence_pack.id}),
        ).finalize()
