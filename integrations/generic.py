"""
SOCPilot AI — Generic JSON Adapter
====================================
Accepts a simple, SIEM-agnostic JSON payload. This is what the bundled
``agent/socpilot_agent.py`` log forwarder sends, and it is the easiest way to
integrate anything that can make an HTTP POST (scripts, CI jobs, other tools).

Payload:
{
  "host":      "HR-PC-21",                 # required-ish: where it happened
  "source":    "auth.log",                 # log file / tool name
  "level":     8,                          # 1-15 (same scale as Wazuh). Default 5
  "title":     "SSH brute force",          # short alert name
  "message":   "Failed password for ...",  # the raw log line(s)
  "timestamp": "2025-01-15T10:23:45Z",     # optional
  "fields":    {"src_ip": "1.2.3.4"}       # optional extra key/values
}
"""

from __future__ import annotations

from typing import Any, Dict

from integrations.base import BaseSIEMAdapter


class GenericAdapter(BaseSIEMAdapter):
    def normalize(self, raw_payload: dict) -> str:
        message = str(raw_payload.get("message", "")).strip()
        if not message and not raw_payload.get("title"):
            raise ValueError("payload needs at least 'message' or 'title'")

        lines = ["=== SOCPILOT AGENT ALERT ==="]
        lines.append(f"Timestamp: {raw_payload.get('timestamp', 'Unknown')}")
        lines.append(f"\nAlert Name: {raw_payload.get('title') or 'Suspicious log activity'}")
        lines.append(f"Severity Level: {self.get_severity_level(raw_payload)}/15")
        lines.append(f"\nHostname: {raw_payload.get('host', 'Unknown')}")
        if raw_payload.get("source"):
            lines.append(f"Log Source: {raw_payload['source']}")

        fields: Dict[str, Any] = raw_payload.get("fields") or {}
        if isinstance(fields, dict):
            for key, value in fields.items():
                lines.append(f"{str(key).replace('_', ' ').title()}: {value}")

        if message:
            lines.append(f"\nRaw Log:\n{message}")
        return "\n".join(lines)

    def get_severity_level(self, raw_payload: dict) -> int:
        try:
            level = int(raw_payload.get("level", 5))
        except (TypeError, ValueError):
            return 5
        return max(1, min(level, 15))
