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


class RequirementConsistencyAgent(ReviewAgent):
    name = "requirement_consistency"

    def run(self, request: ReviewRequest, evidence_pack: EvidencePack) -> AgentResult:
        findings: list[Finding] = []
        if not request.requirements:
            findings.append(
                Finding(
                    id="REQ-MISSING-001",
                    title="缺少需求项证据",
                    severity=Severity.MEDIUM,
                    category="requirement",
                    message="未提供需求项，无法判断是否缺失、过度或不一致实现。",
                    confidence=0.45,
                    evidence_refs=["ev-description"],
                )
            )
        return AgentResult(
            agent_name=self.name,
            version=self.version,
            status=AgentStatus.SUCCESS,
            summary="需求一致性占位检查完成。",
            findings=findings,
            evidence_refs=[item.id for item in evidence_pack.items],
            input_hash=stable_hash({"request": request, "evidence": evidence_pack.id}),
        ).finalize()
