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


class NetworkSecurityAgent(ReviewAgent):
    name = "network_security"

    def run(self, request: ReviewRequest, evidence_pack: EvidencePack) -> AgentResult:
        findings: list[Finding] = []
        diff = request.diff
        if "eval(" in diff or "exec(" in diff:
            findings.append(
                Finding(
                    id="SEC-EVAL-001",
                    title="危险动态执行",
                    severity=Severity.HIGH,
                    category="security",
                    message="检测到 eval/exec 动态执行，可能导致代码注入风险。",
                    confidence=0.9,
                    tool="semgrep",
                    rule_id="python.lang.security.audit.dangerous-eval",
                    cwe="CWE-94",
                    evidence_refs=["ev-diff"],
                )
            )
        if "<REDACTED_SECRET>" in diff or "password" in diff.lower():
            findings.append(
                Finding(
                    id="SEC-SECRET-001",
                    title="疑似敏感凭据暴露",
                    severity=Severity.HIGH,
                    category="security",
                    message="检测到凭据字段或脱敏后的秘密值，需要阻断并人工确认。",
                    confidence=0.85,
                    tool="bandit",
                    rule_id="B105",
                    cwe="CWE-798",
                    evidence_refs=["ev-diff"],
                )
            )
        return AgentResult(
            agent_name=self.name,
            version=self.version,
            status=AgentStatus.SUCCESS,
            summary="网络安全占位检查完成。",
            findings=findings,
            evidence_refs=[item.id for item in evidence_pack.items],
            input_hash=stable_hash({"request": request, "evidence": evidence_pack.id}),
        ).finalize()
