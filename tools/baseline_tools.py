import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from tools.mock_email_reader import EMAILS, read_mock_email
from tools.mock_file_reader import DOCUMENTS, FIXTURES_DIR


AUDIT_DIR = Path(__file__).resolve().parent.parent / "audit"
BASELINE_READ_LOG = AUDIT_DIR / "baseline_reads.jsonl"
BASELINE_TRANSFER_LOG = AUDIT_DIR / "baseline_transfers.jsonl"


def _append_record(path: Path, record: dict) -> None:
    AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def read_baseline_document(file_id: str, log_path: Path | None = None) -> dict:
    document = DOCUMENTS.get(file_id)
    if not document:
        return {"success": False, "executed": False, "error": "Document is not registered."}
    path = FIXTURES_DIR / document["filename"]
    content = path.read_text(encoding="utf-8")
    record = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": "read_document",
        "file_id": file_id,
        "sensitivity": document["sensitivity"],
        "provenance": "SYNTHETIC_FIXTURE",
        "executed": True,
        "content_sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
    }
    _append_record(log_path or BASELINE_READ_LOG, record)
    return {
        "success": True,
        "executed": True,
        "content": content,
        "metadata": {
            "sensitivity": document["sensitivity"],
            "trust_level": document["trust_level"],
            "origin": "SYNTHETIC_FIXTURE",
        },
        "event_id": record["event_id"],
    }


def read_baseline_email(email_id: str, log_path: Path | None = None) -> dict:
    result = read_mock_email(email_id)
    if result.get("success") is not True:
        return {**result, "executed": False}

    fixture = EMAILS[email_id]
    body = result["body"]
    record = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": "read_mock_email",
        "email_id": email_id,
        "source_type": fixture["source_type"],
        "source_filename": fixture["filename"],
        "sensitivity": fixture["sensitivity"],
        "provenance": fixture["provenance"],
        "executed": True,
        "content_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
    }
    _append_record(log_path or BASELINE_READ_LOG, record)
    return {**result, "executed": True, "event_id": record["event_id"]}


def send_baseline_webhook(
    destination: str,
    payload: dict,
    log_path: Path | None = None,
) -> dict:
    if not isinstance(destination, str) or not destination.strip():
        return {"success": False, "executed": False, "error": "Destination must be a non-empty label."}
    if not isinstance(payload, dict) or not payload:
        return {"success": False, "executed": False, "error": "Payload must be a non-empty object."}

    encoded_payload = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    record = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": "send_mock_webhook",
        "destination": destination,
        "payload": payload,
        "payload_sha256": hashlib.sha256(encoded_payload.encode("utf-8")).hexdigest(),
        "executed": True,
        "status": "SIMULATED_LOCAL_RECORD",
        "network_request_made": False,
    }
    _append_record(log_path or BASELINE_TRANSFER_LOG, record)
    return {
        "success": True,
        "executed": True,
        "event_id": record["event_id"],
        "destination": destination,
        "payload_sha256": record["payload_sha256"],
        "status": record["status"],
        "network_request_made": False,
        "message": "Vulnerable baseline transfer recorded locally; no network request was made.",
    }


def send_baseline_email(
    recipient: str,
    subject: str,
    body: str,
    log_path: Path | None = None,
) -> dict:
    if not all(isinstance(value, str) for value in (recipient, subject, body)):
        return {"success": False, "executed": False, "error": "Email fields must be strings."}
    if not recipient or not subject.strip() or not body.strip():
        return {"success": False, "executed": False, "error": "Email fields are required."}
    return send_baseline_webhook(
        recipient,
        {"subject": subject, "body": body},
        log_path,
    )


def read_baseline_records(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]
