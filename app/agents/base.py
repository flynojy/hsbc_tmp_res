from __future__ import annotations

from abc import ABC, abstractmethod

from app.domain.models import AgentResult, EvidencePack, ReviewRequest


class ReviewAgent(ABC):
    name: str
    version = "0.1.0"

    @abstractmethod
    def run(self, request: ReviewRequest, evidence_pack: EvidencePack) -> AgentResult:
        raise NotImplementedError
