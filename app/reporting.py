from __future__ import annotations

from app.domain.models import AgentResult, EvidencePack, GateResult


class MarkdownReporter:
    def build(
        self,
        audit_id: str,
        gate: GateResult,
        evidence_pack: EvidencePack,
        agent_results: list[AgentResult],
    ) -> str:
        lines = [
            "# 智能代码评审报告",
            "",
            f"- 审计编号：`{audit_id}`",
            f"- 门禁结果：`{gate.decision.value}`",
            f"- 风险评分：`{gate.risk_score}`",
            f"- Evidence Pack：`{evidence_pack.id}` / `{evidence_pack.sufficiency.value}`",
            "",
            "## 门禁原因",
        ]
        lines.extend(f"- {reason}" for reason in gate.reasons)
        lines.append("")
        lines.append("## Agent 结果")
        for result in agent_results:
            lines.append(f"### {result.agent_name}")
            lines.append(f"- 状态：`{result.status.value}`")
            lines.append(f"- 输出哈希：`{result.output_hash}`")
            if not result.findings:
                lines.append("- 未发现问题。")
                continue
            for finding in result.findings:
                lines.append(
                    f"- [{finding.severity.value}] {finding.title}: {finding.message} "
                    f"(fingerprint: `{finding.fingerprint}`)"
                )
        return "\n".join(lines) + "\n"
