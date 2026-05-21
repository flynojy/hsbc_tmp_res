from __future__ import annotations

import re
from dataclasses import asdict
from hashlib import sha256

from app.domain.models import (
    AuditEvent,
    ComplianceEvidencePack,
    Redaction,
    ReviewRequest,
    stable_hash,
    utc_now,
)
from app.storage import AuditStore


POLICY_VERSION = "compliance-policy-2026.05"

SECRET_PATTERN = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-./+=]{4,})"
)
PHONE_PATTERN = re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)")
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class ComplianceService:
    def __init__(self, store: AuditStore) -> None:
        self.store = store

    def prepare(self, request: ReviewRequest) -> ComplianceEvidencePack:
        audit_id = self.generate_audit_id(request)
        input_hash = stable_hash(asdict(request))
        sanitized_description, desc_redactions = self.redact(request.pr_description)
        sanitized_diff, diff_redactions = self.redact(request.diff)
        pack = ComplianceEvidencePack(
            audit_id=audit_id,
            input_hash=input_hash,
            sanitized_description=sanitized_description,
            sanitized_diff=sanitized_diff,
            redactions=desc_redactions + diff_redactions,
            permissions={
                "read_repository": True,
                "read_ci_artifacts": True,
                "write_pr_comment": True,
                "upload_sarif": True,
                "external_network": False,
            },
            policy_version=POLICY_VERSION,
        )
        self.store.append(
            AuditEvent(
                audit_id=audit_id,
                stage="compliance",
                kind="input_prepared",
                actor="compliance",
                input_hash=input_hash,
                output_hash=stable_hash(asdict(pack)),
                metadata={
                    "repo": request.repo,
                    "pr_number": request.pr_number,
                    "commit_sha": request.commit_sha,
                    "author": request.author,
                    "redaction_count": len(pack.redactions),
                    "policy_version": POLICY_VERSION,
                },
            )
        )
        return pack

    def record_call(
        self,
        audit_id: str,
        stage: str,
        kind: str,
        actor: str,
        input_payload: object,
        output_payload: object,
        metadata: dict | None = None,
    ) -> None:
        self.store.append(
            AuditEvent(
                audit_id=audit_id,
                stage=stage,
                kind=kind,
                actor=actor,
                input_hash=stable_hash(input_payload),
                output_hash=stable_hash(output_payload),
                metadata=metadata or {},
            )
        )

    @staticmethod
    def generate_audit_id(request: ReviewRequest) -> str:
        seed = "|".join(
            [
                request.repo,
                str(request.pr_number),
                request.commit_sha,
                request.author,
                utc_now(),
            ]
        )
        return "AUD-" + sha256(seed.encode("utf-8")).hexdigest()[:16].upper()

    @staticmethod
    def redact(text: str) -> tuple[str, list[Redaction]]:
        redactions: list[Redaction] = []

        def replace_secret(match: re.Match[str]) -> str:
            key = match.group(1)
            original = match.group(0)
            replacement = f"{key}=<REDACTED_SECRET>"
            redactions.append(
                Redaction("secret", stable_hash(original), replacement)
            )
            return replacement

        def replace_phone(match: re.Match[str]) -> str:
            original = match.group(1)
            replacement = "<REDACTED_PHONE>"
            redactions.append(Redaction("phone", stable_hash(original), replacement))
            return replacement

        def replace_email(match: re.Match[str]) -> str:
            original = match.group(0)
            replacement = "<REDACTED_EMAIL>"
            redactions.append(Redaction("email", stable_hash(original), replacement))
            return replacement

        redacted = SECRET_PATTERN.sub(replace_secret, text)
        redacted = PHONE_PATTERN.sub(replace_phone, redacted)
        redacted = EMAIL_PATTERN.sub(replace_email, redacted)
        return redacted, redactions
