from __future__ import annotations

from app.domain.models import (
    AgentResult,
    EvidencePack,
    GateDecision,
    GateResult,
    Severity,
    SufficiencyLevel,
)


class SynthesisService:
    def decide(self, agent_results: list[AgentResult], evidence_pack: EvidencePack) -> GateResult:
        findings = [finding for result in agent_results for finding in result.findings]
        high_risk = [
            finding
            for finding in findings
            if finding.severity in {Severity.HIGH, Severity.CRITICAL}
        ]
        low_confidence = [finding for finding in findings if finding.confidence < 0.5]
        reasons: list[str] = []

        if high_risk:
            decision = GateDecision.BLOCK
            reasons.append("存在高危或严重问题，触发门禁阻断。")
        elif evidence_pack.sufficiency == SufficiencyLevel.INSUFFICIENT or low_confidence:
            decision = GateDecision.MANUAL_REVIEW
            reasons.append("证据不足或存在低置信度问题，进入人工复核。")
        else:
            decision = GateDecision.PASS
            reasons.append("未发现阻断问题，允许通过并输出评论。")

        if evidence_pack.sufficiency != SufficiencyLevel.SUFFICIENT:
            reasons.append(f"Evidence Pack 充分性为 {evidence_pack.sufficiency.value}。")

        risk_score = min(
            100,
            len(high_risk) * 35
            + sum(15 for f in findings if f.severity == Severity.MEDIUM)
            + sum(5 for f in findings if f.severity == Severity.LOW)
            + (20 if evidence_pack.sufficiency == SufficiencyLevel.INSUFFICIENT else 0),
        )
        return GateResult(
            decision=decision,
            risk_score=risk_score,
            reasons=reasons,
            finding_count=len(findings),
            high_risk_count=len(high_risk),
            manual_review_count=len(low_confidence),
        )
