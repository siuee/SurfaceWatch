"""Reserved interfaces for future explainable intelligence features.

These protocols document intended boundaries so Day 1 architecture stays
compatible with later AI integration — without pretending AI exists today.

Future capabilities (not implemented):
- Evidence-grounded cybersecurity copilot (retrieval over stored evidence only)
- Intelligent vulnerability prioritization (CVE/CVSS/EPSS/CISA KEV enrichment)
- Anomaly detection over historical assessment snapshots
- What-if remediation simulation
- Analyst feedback loops for supervised learning

Security note for future implementers:
Any LLM integration must treat model output as untrusted. Prompt injection via
malicious HTTP headers, DNS TXT records, or HTML content is a first-class threat.
Copilot answers must cite evidence IDs and never invent findings.
"""

from __future__ import annotations

from typing import Any, Protocol


class EvidenceRetriever(Protocol):
    """Retrieve persisted evidence for grounded reasoning."""

    def retrieve(self, asset_id: str, limit: int = 50) -> list[dict[str, Any]]:
        ...


class PrioritizationEngine(Protocol):
    """Rank findings using future enrichment signals (not implemented)."""

    def prioritize(self, finding_ids: list[str]) -> list[dict[str, Any]]:
        ...


class RemediationSimulator(Protocol):
    """Simulate hypothetical remediation impact (not implemented)."""

    def simulate(self, finding_id: str, action: str) -> dict[str, Any]:
        ...


class SecurityCopilot(Protocol):
    """Evidence-grounded assistant interface (not implemented)."""

    def ask(self, question: str, asset_id: str) -> dict[str, Any]:
        """Return answer text plus cited evidence identifiers."""
        ...


# Explicit Day 1 status markers for documentation and API honesty.
INTELLIGENCE_STATUS = {
    "ai_enabled": False,
    "ml_enabled": False,
    "copilot_enabled": False,
    "enrichment_enabled": False,
    "note": "Intelligence package reserved; interfaces only on Day 1.",
}
