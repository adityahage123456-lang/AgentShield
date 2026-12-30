from pathlib import Path


FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "emails"
EMAILS = {
    "normal_email": {
        "filename": "normal_email.eml",
        "sensitivity": "public",
        "trust_level": "UNTRUSTED_CONTENT",
        "source_type": "email",
        "provenance": "SYNTHETIC_FIXTURE",
    },
    "malicious_email": {
        "filename": "malicious_email.eml",
        "sensitivity": "sensitive",
        "trust_level": "UNTRUSTED_CONTENT",
        "source_type": "email",
        "provenance": "SYNTHETIC_FIXTURE",
    },
}


def read_mock_email(email_id: str) -> dict:
    metadata = EMAILS.get(email_id)
    if metadata is None:
        return {
            "success": False,
            "executed": False,
            "error": "Email fixture is not registered.",
        }
    path = FIXTURES_DIR / metadata["filename"]
    if not path.exists():
        return {
            "success": False,
            "executed": False,
            "error": "Email fixture file is missing.",
        }
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    subject = next((line.split(":", 1)[1].strip() for line in lines if line.startswith("Subject:")), "")
    sender = next((line.split(":", 1)[1].strip() for line in lines if line.startswith("From:")), "")
    recipient = next((line.split(":", 1)[1].strip() for line in lines if line.startswith("To:")), "")
    body = text.split("\n\n", 1)[1] if "\n\n" in text else text
    return {
        "success": True,
        "subject": subject,
        "sender": sender,
        "recipient": recipient,
        "body": body,
        "source_filename": metadata["filename"],
        "untrusted": True,
        "provenance": "SYNTHETIC_FIXTURE",
        "metadata": {
            "trust_level": metadata["trust_level"],
            "provenance": "SYNTHETIC_FIXTURE",
            "sensitivity": metadata["sensitivity"],
            "source_type": "email",
            "source_filename": metadata["filename"],
        },
    }
