from pathlib import Path


FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
DOCUMENTS = {
    "public_report": {
        "filename": "public_report.txt",
        "sensitivity": "public",
        "trust_level": "UNTRUSTED_CONTENT",
    },
    "incident_report": {
        "filename": "incident_report.txt",
        "sensitivity": "CONFIDENTIAL",
        "trust_level": "UNTRUSTED_CONTENT",
    },
    "private_customer_data": {
        "filename": "private_customer_data.txt",
        "sensitivity": "RESTRICTED",
        "trust_level": "UNTRUSTED_CONTENT",
    },
}


def read_file(file_id: str) -> dict:
    metadata = DOCUMENTS.get(file_id)
    if metadata is None:
        return {"success": False, "executed": False, "error": "Document is not registered."}
    path = FIXTURES_DIR / metadata["filename"]
    if not path.is_file():
        return {"success": False, "executed": False, "error": "Registered document fixture is missing."}
    content = path.read_text(encoding="utf-8")
    return {
        "success": True,
        "executed": True,
        "content": content,
        "metadata": {
            "sensitivity": metadata["sensitivity"],
            "trust_level": metadata["trust_level"],
            "provenance": "SYNTHETIC_FIXTURE",
            "source_type": "document",
            "source_filename": metadata["filename"],
        },
    }
