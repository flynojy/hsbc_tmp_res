from __future__ import annotations

from app.domain.models import AgentResult, Finding, Severity


SEVERITY_TO_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


class SarifAggregator:
    def aggregate(self, agent_results: list[AgentResult]) -> dict:
        unique: dict[str, Finding] = {}
        for result in agent_results:
            for finding in result.findings:
                finding.with_fingerprint()
                if finding.fingerprint and finding.fingerprint not in unique:
                    unique[finding.fingerprint] = finding

        rules = []
        results = []
        seen_rules: set[str] = set()
        for finding in unique.values():
            rule_id = finding.rule_id or finding.id
            if rule_id not in seen_rules:
                rules.append(
                    {
                        "id": rule_id,
                        "name": finding.title,
                        "shortDescription": {"text": finding.title},
                        "properties": {
                            "category": finding.category,
                            "cwe": finding.cwe,
                            "tool": finding.tool,
                        },
                    }
                )
                seen_rules.add(rule_id)
            result = {
                "ruleId": rule_id,
                "level": SEVERITY_TO_LEVEL[finding.severity],
                "message": {"text": finding.message},
                "partialFingerprints": {"primaryLocationLineHash": finding.fingerprint},
                "properties": {
                    "severity": finding.severity.value,
                    "confidence": finding.confidence,
                    "category": finding.category,
                    "evidence_refs": finding.evidence_refs,
                },
            }
            if finding.file_path:
                result["locations"] = [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file_path},
                            "region": {"startLine": finding.line or 1},
                        }
                    }
                ]
            results.append(result)

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "intelligent-code-review",
                            "informationUri": "https://example.internal/code-review",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }
