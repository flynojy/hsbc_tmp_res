from __future__ import annotations

from dataclasses import asdict

from app.agents.logic import LogicFunctionAgent
from app.agents.requirement import RequirementConsistencyAgent
from app.agents.security import NetworkSecurityAgent
from app.agents.style import CodingStyleAgent
from app.compliance import ComplianceService
from app.domain.models import ReviewRequest, ReviewResponse, stable_hash
from app.evidence import EvidenceBuilder
from app.reporting import MarkdownReporter
from app.sarif import SarifAggregator
from app.storage import AuditStore
from app.synthesis import SynthesisService


class ReviewService:
    def __init__(self, store: AuditStore | None = None) -> None:
        self.store = store or AuditStore()
        self.compliance = ComplianceService(self.store)
        self.evidence_builder = EvidenceBuilder()
        self.agents = [
            RequirementConsistencyAgent(),
            LogicFunctionAgent(),
            CodingStyleAgent(),
            NetworkSecurityAgent(),
        ]
        self.sarif = SarifAggregator()
        self.synthesis = SynthesisService()
        self.reporter = MarkdownReporter()

    def review(self, request: ReviewRequest) -> ReviewResponse:
        compliance_pack = self.compliance.prepare(request)
        evidence_pack = self.evidence_builder.build(compliance_pack, request.requirements)
        self.compliance.record_call(
            audit_id=compliance_pack.audit_id,
            stage="evidence",
            kind="evidence_pack_built",
            actor="rag",
            input_payload=compliance_pack,
            output_payload=evidence_pack,
            metadata={
                "sufficiency": evidence_pack.sufficiency.value,
                "missing_evidence": evidence_pack.missing_evidence,
            },
        )

        sanitized_request = ReviewRequest(
            repo=request.repo,
            pr_number=request.pr_number,
            commit_sha=request.commit_sha,
            author=request.author,
            pr_title=request.pr_title,
            pr_description=compliance_pack.sanitized_description,
            diff=compliance_pack.sanitized_diff,
            requirements=request.requirements,
        )

        agent_results = []
        for agent in self.agents:
            result = agent.run(sanitized_request, evidence_pack)
            self.compliance.record_call(
                audit_id=compliance_pack.audit_id,
                stage="agent",
                kind="agent_result",
                actor=agent.name,
                input_payload={
                    "request_hash": stable_hash(asdict(sanitized_request)),
                    "evidence_pack_id": evidence_pack.id,
                },
                output_payload=result,
                metadata={
                    "agent_version": agent.version,
                    "finding_count": len(result.findings),
                    "evidence_refs": result.evidence_refs,
                },
            )
            agent_results.append(result)

        sarif = self.sarif.aggregate(agent_results)
        self.compliance.record_call(
            audit_id=compliance_pack.audit_id,
            stage="compliance",
            kind="sarif_aggregated",
            actor="compliance",
            input_payload=agent_results,
            output_payload=sarif,
            metadata={"sarif_version": "2.1.0"},
        )

        gate = self.synthesis.decide(agent_results, evidence_pack)
        report = self.reporter.build(
            compliance_pack.audit_id, gate, evidence_pack, agent_results
        )
        self.compliance.record_call(
            audit_id=compliance_pack.audit_id,
            stage="synthesis",
            kind="gate_decision",
            actor="synthesis",
            input_payload={"agent_results": agent_results, "evidence_pack": evidence_pack},
            output_payload={"gate": gate, "report_hash": stable_hash(report)},
            metadata={"decision": gate.decision.value, "risk_score": gate.risk_score},
        )

        return ReviewResponse(
            audit_id=compliance_pack.audit_id,
            gate=gate,
            evidence_pack=evidence_pack,
            agent_results=agent_results,
            sarif=sarif,
            markdown_report=report,
        )

    def replay(self, audit_id: str) -> dict:
        events = self.store.list_by_audit_id(audit_id)
        return {"audit_id": audit_id, "event_count": len(events), "events": events}
