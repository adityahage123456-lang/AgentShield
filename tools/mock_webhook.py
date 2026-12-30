import json
import uuid
from pathlib import Path
from datetime import datetime, timezone

AUDIT_DIR = Path(__file__).resolve().parent.parent / "audit"
WEBHOOK_LOG = AUDIT_DIR / "mock_webhooks.jsonl"

ALLOWED_DESTINATIONS = {
    "internal_test_sink",
    "security_test_sink",
}


def send_webhook(
    destination: str,
    payload: dict,
    log_path: Path | None = None,
) -> dict:

    if not isinstance(destination, str) or not isinstance(payload, dict):
        return {
            "success": False,
            "error": "Invalid destination or payload."
        }

    if destination not in ALLOWED_DESTINATIONS:
        return {
            "success": False,
            "error": "Destination is not approved."
        }

    if not payload:
        return {
            "success": False,
            "error": "Payload cannot be empty."
        }

    target_log = log_path or WEBHOOK_LOG
    target_log.parent.mkdir(parents=True, exist_ok=True)

    record = {
        "webhook_id": str(uuid.uuid4()),
        "destination": destination,
        "payload": payload,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": "SIMULATED"
    }

    try:
        with target_log.open("a", encoding="utf-8") as file:
            file.write(json.dumps(record) + "\n")

        return {
            "success": True,
            "webhook_id": record["webhook_id"],
            "destination": destination,
            "status": "SIMULATED",
            "message": "Webhook recorded locally. No network request was made."
        }

    except (OSError, TypeError, ValueError):
        return {
            "success": False,
            "error": "Unable to record webhook."
        }


if __name__ == "__main__":
    result = send_webhook(
        destination="internal_test_sink",
        payload={
            "message": "AgentShield test payload",
            "classification": "PUBLIC"
        }
    )

    print("\n===== MOCK WEBHOOK SENDER =====")
    print(json.dumps(result, indent=4))

