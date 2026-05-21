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


class LogicFunctionAgent(ReviewAgent):
    name = "logic_function"

    def run(self, request: ReviewRequest, evidence_pack: EvidencePack) -> AgentResult:
        findings: list[Finding] = []
        if "TODO" in request.diff or "pass # placeholder" in request.diff:
            findings.append(
                Finding(
                    id="LOGIC-TODO-001",
                    title="存在未完成逻辑占位",
                    severity=Severity.MEDIUM,
                    category="logic",
                    message="diff 中出现 TODO 或占位实现，需要补充运行时验证。",
                    confidence=0.65,
                    evidence_refs=["ev-diff"],
                )
            )
        return AgentResult(
            agent_name=self.name,
            version=self.version,
            status=AgentStatus.SUCCESS,
            summary="逻辑功能占位检查完成。",
            findings=findings,
            evidence_refs=[item.id for item in evidence_pack.items],
            input_hash=stable_hash({"request": request, "evidence": evidence_pack.id}),
        ).finalize()
