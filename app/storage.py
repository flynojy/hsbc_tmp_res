from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from app.domain.models import AuditEvent, to_dict


class AuditStore:
    def __init__(self, path: str | Path = "data/audit/audit_events.jsonl") -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, event: AuditEvent) -> None:
        with self.path.open("a", encoding="utf-8") as fp:
            fp.write(json.dumps(to_dict(event), ensure_ascii=False) + "\n")

    def list_by_audit_id(self, audit_id: str) -> list[dict]:
        if not self.path.exists():
            return []
        events: list[dict] = []
        with self.path.open("r", encoding="utf-8") as fp:
            for line in fp:
                if not line.strip():
                    continue
                item = json.loads(line)
                if item.get("audit_id") == audit_id:
                    events.append(item)
        return events
