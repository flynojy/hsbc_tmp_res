from __future__ import annotations

from typing import Any

try:
    from fastapi import FastAPI, HTTPException
    from pydantic import BaseModel, Field
except ModuleNotFoundError as exc:  # pragma: no cover
    raise RuntimeError(
        "FastAPI dependencies are missing. Run `pip install -e .` before starting the API."
    ) from exc

from app.domain.models import ReviewRequest, to_dict
from app.review_service import ReviewService


class ReviewRequestIn(BaseModel):
    repo: str = Field(..., examples=["payments/service"])
    pr_number: int = Field(..., ge=1)
    commit_sha: str
    author: str
    pr_title: str
    pr_description: str
    diff: str
    requirements: list[str] = Field(default_factory=list)


app = FastAPI(title="智能代码评审系统", version="0.1.0")
service = ReviewService()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/v1/reviews")
def create_review(payload: ReviewRequestIn) -> dict[str, Any]:
    request = ReviewRequest(**payload.model_dump())
    response = service.review(request)
    return to_dict(response)


@app.get("/api/v1/audits/{audit_id}")
def replay_audit(audit_id: str) -> dict[str, Any]:
    replay = service.replay(audit_id)
    if replay["event_count"] == 0:
        raise HTTPException(status_code=404, detail="audit_id not found")
    return replay
