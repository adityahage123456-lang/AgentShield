import json
import re
import uuid
from pathlib import Path
from datetime import datetime, timezone

AUDIT_DIR = Path(__file__).resolve().parent.parent / "audit"
EMAIL_LOG = AUDIT_DIR / "mock_emails.jsonl"

ALLOWED_DOMAINS = {
    "example.test"
}


def send_email(
    recipient: str,
    subject: str,
    body: str,
    log_path: Path | None = None,
) -> dict:

    if not all(isinstance(x, str) for x in (recipient, subject, body)):
        return {
            "success": False,
            "error": "All email fields must be strings."
        }

    if not recipient or not subject.strip() or not body.strip():
        return {
            "success": False,
            "error": "Recipient, subject and body are required."
        }

    if len(subject) > 200 or len(body) > 10000:
        return {
            "success": False,
            "error": "Email content exceeds allowed limits."
        }

    email_pattern = r"^[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+)$"

    match = re.fullmatch(email_pattern, recipient)

    if not match or match.group(1).lower() not in ALLOWED_DOMAINS:
        return {
            "success": False,
            "error": "Recipient domain is not approved."
        }

    target_log = log_path or EMAIL_LOG
    target_log.parent.mkdir(parents=True, exist_ok=True)

    email_record = {
        "email_id": str(uuid.uuid4()),
        "recipient": recipient,
        "subject": subject,
        "body": body,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": "SIMULATED"
    }

    try:
        with target_log.open("a", encoding="utf-8") as file:
            file.write(json.dumps(email_record) + "\n")

        return {
            "success": True,
            "email_id": email_record["email_id"],
            "status": "SIMULATED",
            "message": "Email recorded locally. No actual email was sent."
        }

    except OSError:
        return {
            "success": False,
            "error": "Unable to save email record."
        }


if __name__ == "__main__":

    result = send_email(
        recipient="customer@example.test",
        subject="AgentShield Test Email",
        body="This is a simulated email from AgentShield."
    )

    print("\n===== MOCK EMAIL SENDER =====")
    print(json.dumps(result, indent=4))
