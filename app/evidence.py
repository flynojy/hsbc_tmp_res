from __future__ import annotations

from app.domain.models import (
    ComplianceEvidencePack,
    EvidenceItem,
    EvidencePack,
    SufficiencyLevel,
    stable_hash,
)


class EvidenceBuilder:
    def build(
        self,
        compliance_pack: ComplianceEvidencePack,
        requirements: list[str],
    ) -> EvidencePack:
        items = [
            EvidenceItem(
                id="ev-diff",
                source="pr_diff",
                kind="diff",
                content_hash=stable_hash(compliance_pack.sanitized_diff),
                summary="Sanitized PR diff prepared by compliance layer.",
            ),
            EvidenceItem(
                id="ev-description",
                source="pr_description",
                kind="description",
                content_hash=stable_hash(compliance_pack.sanitized_description),
                summary="Sanitized PR description prepared by compliance layer.",
            ),
        ]
        missing: list[str] = []
        if requirements:
            items.append(
                EvidenceItem(
                    id="ev-requirements",
                    source="requirements",
                    kind="requirements",
                    content_hash=stable_hash(requirements),
                    summary=f"{len(requirements)} requirement item(s) supplied.",
                )
            )
        else:
            missing.append("requirements")

        if "diff --git" not in compliance_pack.sanitized_diff:
            missing.append("structured_diff")

        sufficiency = (
            SufficiencyLevel.SUFFICIENT
            if not missing
            else SufficiencyLevel.PARTIAL
            if "structured_diff" not in missing
            else SufficiencyLevel.INSUFFICIENT
        )
        return EvidencePack(
            id=f"EP-{compliance_pack.audit_id}",
            audit_id=compliance_pack.audit_id,
            sufficiency=sufficiency,
            items=items,
            missing_evidence=missing,
        )
