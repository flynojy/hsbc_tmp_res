from __future__ import annotations

from pathlib import Path

from app.domain.models import GateDecision, ReviewRequest
from app.review_service import ReviewService
from app.storage import AuditStore


def make_service(tmp_path: Path) -> ReviewService:
    return ReviewService(AuditStore(tmp_path / "audit.jsonl"))


def test_review_blocks_high_risk_security_issue(tmp_path: Path) -> None:
    service = make_service(tmp_path)
    response = service.review(
        ReviewRequest(
            repo="payments/service",
            pr_number=1,
            commit_sha="abc123",
            author="wangpeng",
            pr_title="dangerous eval",
            pr_description="add feature",
            diff='diff --git a/app.py b/app.py\n+eval(user_input)\n+password = "abc123"',
            requirements=["禁止动态执行", "禁止凭据泄露"],
        )
    )

    assert response.audit_id.startswith("AUD-")
    assert response.gate.decision == GateDecision.BLOCK
    assert response.gate.high_risk_count >= 1
    assert response.sarif["version"] == "2.1.0"
    assert "智能代码评审报告" in response.markdown_report

    replay = service.replay(response.audit_id)
    assert replay["event_count"] >= 5
    assert any(event["kind"] == "input_prepared" for event in replay["events"])
    assert any(event["kind"] == "sarif_aggregated" for event in replay["events"])


def test_review_enters_manual_review_when_evidence_is_insufficient(tmp_path: Path) -> None:
    service = make_service(tmp_path)
    response = service.review(
        ReviewRequest(
            repo="payments/service",
            pr_number=2,
            commit_sha="def456",
            author="wangpeng",
            pr_title="small change",
            pr_description="minor update",
            diff="+print('hello')",
        )
    )

    assert response.gate.decision == GateDecision.MANUAL_REVIEW
    assert response.evidence_pack.sufficiency.value == "insufficient"
    assert "requirements" in response.evidence_pack.missing_evidence


def test_redaction_keeps_secrets_out_of_report(tmp_path: Path) -> None:
    service = make_service(tmp_path)
    response = service.review(
        ReviewRequest(
            repo="payments/service",
            pr_number=3,
            commit_sha="ghi789",
            author="wangpeng",
            pr_title="sanitize",
            pr_description="contact user@example.com phone 13800138000",
            diff='diff --git a/app.py b/app.py\n+token = "abcd1234"',
            requirements=["脱敏"],
        )
    )

    replay = service.replay(response.audit_id)
    assert "user@example.com" not in response.markdown_report
    assert "13800138000" not in response.markdown_report
    assert any(
        event["metadata"].get("redaction_count", 0) >= 2 for event in replay["events"]
    )
