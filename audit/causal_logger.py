from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


REDACTED_KEYS = {
    "body",
    "content",
    "payload",
    "text",
    "email_body",
}


def _redact(value: Any, key: str = "") -> Any:
    if key.lower() in REDACTED_KEYS:
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): _redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(item) for item in value]
    if isinstance(value, str) and len(value) > 1000:
        return f"[REDACTED {len(value)} characters]"
    return value


class CausalLogger:
    def __init__(self, path: str | Path | None = None) -> None:
        root = Path(__file__).resolve().parent
        self.log_path = Path(path) if path is not None else root / "causal_audit.jsonl"
        self.path = self.log_path

    @staticmethod
    def _hash_payload(record: dict) -> str:
        payload = {key: value for key, value in record.items() if key != "record_hash"}
        encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def read(self) -> list[dict]:
        if not self.log_path.exists():
            return []
        records = []
        with self.log_path.open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(f"Malformed causal audit record on line {line_number}: {error}") from error
                if not isinstance(record, dict):
                    raise ValueError(f"Causal audit record on line {line_number} is not an object.")
                records.append(record)
        return records

    def read_redacted(self) -> list[dict]:
        return self.read()

    def log(self, event: dict) -> dict:
        if not isinstance(event, dict):
            raise TypeError("Causal audit events must be dictionaries.")
        records = self.read()
        previous_hash = records[-1].get("record_hash", records[-1].get("hash", "0" * 64)) if records else "0" * 64
        safe = _redact(event)
        now = datetime.now(timezone.utc).isoformat()
        entry = {
            "event_id": f"evt-{len(records) + 1:06d}",
            "record_id": f"rec-{len(records) + 1:06d}",
            "timestamp": now,
            "event_type": safe.get("event_type", "decision"),
            "session_id": safe.get("session_id", safe.get("request_id", "")),
            "request_id": safe.get("request_id", safe.get("session_id", "")),
            "tool": safe.get("tool", "unknown"),
            "arguments": safe.get("arguments", {}),
            "original_intent": safe.get("original_intent", ""),
            "intent_passport_id": safe.get("intent_passport_id"),
            "data_sensitivity": safe.get("data_sensitivity", ""),
            "data_provenance": safe.get("data_provenance", ""),
            "trust_level": safe.get("trust_level", ""),
            "source_type": safe.get("source_type", ""),
            "source_filename": safe.get("source_filename", ""),
            "context": safe.get("context", {}),
            "intent_drift": safe.get("intent_drift", {}),
            "taint_propagation": safe.get("taint_propagation", []),
            "decision": safe.get("decision", "ALLOW"),
            "rule": safe.get("rule", "POLICY_REVIEW"),
            "reason": safe.get("reason", safe.get("explanation", "")),
            "explanation": safe.get("explanation", safe.get("reason", "")),
            "execution_attempted": safe.get("execution_attempted", True),
            "actually_executed": safe.get("actually_executed", False),
            "previous_hash": previous_hash,
        }
        reserved = set(entry)
        entry.update({key: value for key, value in safe.items() if key not in reserved and key not in {"hash", "record_hash"}})
        entry["record_hash"] = self._hash_payload(entry)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
        return entry

    def record(self, **record) -> dict:
        event_type = record.pop("event_type", "decision")
        record["event_type"] = event_type
        return self.log(record)

    def log_execution(self, decision: dict, result: dict, executed: bool = True) -> dict:
        return self.log({
            "event_type": "execution",
            "session_id": decision.get("session_id", ""),
            "request_id": decision.get("request_id", ""),
            "tool": decision.get("tool", "unknown"),
            "arguments": decision.get("arguments", {}),
            "original_intent": decision.get("original_intent", ""),
            "intent_passport_id": decision.get("intent_passport_id"),
            "data_sensitivity": decision.get("data_sensitivity", ""),
            "data_provenance": decision.get("data_provenance", ""),
            "trust_level": decision.get("trust_level", ""),
            "source_type": decision.get("source_type", ""),
            "source_filename": decision.get("source_filename", ""),
            "context": decision.get("context", {}),
            "decision": decision.get("decision", "ALLOW"),
            "rule": decision.get("rule", "POLICY_REVIEW"),
            "reason": decision.get("reason", ""),
            "explanation": decision.get("explanation", ""),
            "execution_attempted": True,
            "actually_executed": executed,
            "execution_succeeded": result.get("success") is True,
            "tool_result": result,
        })

    def verify(self) -> dict:
        try:
            records = self.read()
        except (OSError, ValueError):
            return {"valid": False, "record_count": 0}
        previous_hash = "0" * 64
        for record in records:
            stored_hash = record.get("record_hash")
            if stored_hash is None:
                stored_hash = record.get("hash")
                if stored_hash is None:
                    return {"valid": False, "record_count": len(records)}
                payload = {key: value for key, value in record.items() if key != "hash"}
                encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
                computed = hashlib.sha256(encoded).hexdigest()
            else:
                computed = self._hash_payload(record)
            if record.get("previous_hash") != previous_hash or stored_hash != computed:
                return {"valid": False, "record_count": len(records)}
            previous_hash = stored_hash
        return {"valid": True, "record_count": len(records)}
