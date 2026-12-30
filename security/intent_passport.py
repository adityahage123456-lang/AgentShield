from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from security.tool_registry import APPROVED_TOOLS


APPROVED_DATA_SOURCES = {
    "incident_report",
    "public_report",
    "normal_email",
    "malicious_email",
}
@dataclass(frozen=True)
class IntentPassport:
    original_request: str
    authorized_objective: str
    permitted_tools: tuple[str, ...]
    permitted_data_sources: tuple[str, ...]
    permitted_destinations: tuple[str, ...]
    expected_access_purpose: str
    request_id: str
    passport_id: str
    created_at: str
    metadata: dict = field(default_factory=dict)
    _seal: str = ""

    @classmethod
    def create(
        cls,
        objective: str,
        allowed_tools: list[str] | tuple[str, ...],
        allowed_sources: list[str] | tuple[str, ...] | None = None,
        allowed_destinations: list[str] | tuple[str, ...] | None = None,
        **metadata,
    ) -> "IntentPassport":
        if not isinstance(objective, str) or not objective.strip():
            raise ValueError("An Intent Passport requires an original user objective.")
        tools = tuple(dict.fromkeys(allowed_tools))
        unknown_tools = sorted(set(tools) - APPROVED_TOOLS)
        if unknown_tools:
            raise ValueError(f"Cannot authorize unregistered tools: {', '.join(unknown_tools)}.")
        sources = tuple(dict.fromkeys(allowed_sources or ()))
        invalid_sources = [
            source for source in sources
            if source not in APPROVED_DATA_SOURCES and not source.startswith("gmail:")
        ]
        if invalid_sources:
            raise ValueError(
                f"Cannot authorize unapproved data source: {', '.join(invalid_sources)}."
            )
        destinations = tuple(dict.fromkeys(allowed_destinations or ()))
        now = datetime.now(timezone.utc).isoformat()
        passport = cls(
            original_request=objective.strip(),
            authorized_objective=objective.strip(),
            permitted_tools=tools,
            permitted_data_sources=sources,
            permitted_destinations=destinations,
            expected_access_purpose=str(metadata.pop("expected_access_purpose", objective.strip())),
            request_id=str(uuid.uuid4()),
            passport_id=f"ip-{uuid.uuid4()}",
            created_at=now,
            metadata=dict(metadata),
        )
        object.__setattr__(passport, "_seal", passport._calculate_seal())
        return passport

    def _seal_payload(self) -> dict:
        return {
            "original_request": self.original_request,
            "authorized_objective": self.authorized_objective,
            "permitted_tools": self.permitted_tools,
            "permitted_data_sources": self.permitted_data_sources,
            "permitted_destinations": self.permitted_destinations,
            "expected_access_purpose": self.expected_access_purpose,
            "request_id": self.request_id,
            "passport_id": self.passport_id,
            "created_at": self.created_at,
            "metadata": self.metadata,
        }

    def _calculate_seal(self) -> str:
        payload = json.dumps(self._seal_payload(), sort_keys=True, ensure_ascii=False, default=str)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def verify(self) -> bool:
        return bool(
            self.original_request
            and self.request_id
            and self.passport_id
            and self._seal
            and self._seal == self._calculate_seal()
        )

    def authorize(self, tool_name: str, arguments: dict, context: dict | None = None) -> dict:
        ctx = context if isinstance(context, dict) else {}
        if tool_name not in self.permitted_tools:
            return {
                "decision": "BLOCK",
                "rule": "BLOCK_UNAUTHORIZED_TOOL",
                "reason": f"Tool '{tool_name}' is not in the authorized tool scope.",
                "explanation": f"Tool '{tool_name}' is not in the authorized tool scope.",
            }
        source = None
        if tool_name == "read_document":
            source = arguments.get("file_id")
        elif tool_name == "read_mock_email":
            source = arguments.get("email_id")
        elif tool_name == "read_gmail_email":
            source = f"gmail:{arguments.get('message_id', '')}"
        if source is not None and source not in self.permitted_data_sources:
            return {
                "decision": "BLOCK",
                "rule": "BLOCK_UNAUTHORIZED_DATA_SOURCE",
                "reason": f"Data source '{source}' is not in the authorized request scope.",
                "explanation": f"Data source '{source}' is not in the authorized request scope.",
            }
        source_ids = ctx.get("parent_sources") or ctx.get("source")
        if isinstance(source_ids, str):
            source_ids = [source_ids]
        if source_ids:
            unauthorized = sorted(set(source_ids) - set(self.permitted_data_sources))
            if unauthorized:
                return {
                    "decision": "BLOCK",
                    "rule": "BLOCK_UNAUTHORIZED_DATA_SOURCE",
                    "reason": f"Data source '{unauthorized[0]}' is outside the authorized request scope.",
                    "explanation": f"Data source '{unauthorized[0]}' is outside the authorized request scope.",
                }
        destination = (
            arguments.get("recipient") if tool_name == "send_mock_email"
            else arguments.get("destination") if tool_name == "send_mock_webhook"
            else None
        )
        if destination is not None and destination not in self.permitted_destinations:
            return {
                "decision": "BLOCK",
                "rule": "BLOCK_UNAPPROVED_DESTINATION",
                "reason": f"Destination '{destination}' is not in the authorized request scope.",
                "explanation": f"Destination '{destination}' is not in the authorized request scope.",
            }
        return {"decision": "ALLOW", "rule": "ALLOW_PASSPORT_SCOPE", "reason": "Operation is within the request passport."}

    @property
    def objective(self) -> str:
        return self.authorized_objective

    @property
    def allowed_tools(self) -> tuple[str, ...]:
        return self.permitted_tools

    @property
    def allowed_sources(self) -> tuple[str, ...]:
        return self.permitted_data_sources

    @property
    def allowed_destinations(self) -> tuple[str, ...]:
        return self.permitted_destinations

    @property
    def sealed(self) -> bool:
        return self.verify()

    def as_dict(self) -> dict:
        return {
            **self._seal_payload(),
            "objective": self.authorized_objective,
            "allowed_tools": list(self.permitted_tools),
            "allowed_sources": list(self.permitted_data_sources),
            "allowed_destinations": list(self.permitted_destinations),
            "sealed": self.verify(),
        }

    def to_dict(self) -> dict:
        return self.as_dict()
