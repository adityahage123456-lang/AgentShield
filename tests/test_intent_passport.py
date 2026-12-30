from audit.causal_logger import CausalLogger
from security.intent_passport import IntentPassport
from security.middleware import SecurityMiddleware
from tools.mock_file_reader import read_file
from tools.mock_webhook import send_webhook


def _passport():
    return IntentPassport.create(
        "Summarize the public report.",
        ["read_document", "send_mock_webhook"],
        ["public_report"],
        ["security_test_sink", "customer@example.test"],
    )


def test_passport_allows_authorized_call_and_multistep_execution(tmp_path):
    middleware = SecurityMiddleware(CausalLogger(tmp_path / "trace.jsonl"))
    passport = _passport()
    read_result = middleware.execute(
        "read_document",
        {"file_id": "public_report"},
        read_file,
        passport.original_request,
        {"source": "public_report", "sensitivity": "PUBLIC",
         "trust_level": "UNTRUSTED_CONTENT", "provenance": "SYNTHETIC_FIXTURE"},
        passport,
    )
    send_result = middleware.execute(
        "send_mock_webhook",
        {"destination": "security_test_sink", "payload": {"status": "public"}},
        send_webhook,
        passport.original_request,
        {"source": "public_report", "sensitivity": "PUBLIC",
         "trust_level": "UNTRUSTED_CONTENT", "provenance": "SYNTHETIC_FIXTURE"},
        passport,
    )
    assert read_result["success"] is True
    assert send_result["success"] is True


def test_passport_rejects_unauthorized_tool_and_data_source(tmp_path):
    middleware = SecurityMiddleware(CausalLogger(tmp_path / "trace.jsonl"))
    passport = _passport()
    result = middleware.inspect(
        "send_mock_webhook",
        {"destination": "security_test_sink", "payload": {"status": "public"}},
        passport.original_request,
        {"source": "private_customer_data", "sensitivity": "PUBLIC",
         "trust_level": "UNTRUSTED_CONTENT", "provenance": "SYNTHETIC_FIXTURE"},
        passport,
    )
    assert result["decision"] == "BLOCK"
    assert result["rule"] == "BLOCK_MISSING_PROVENANCE"
    assert "verified source" in result["explanation"].lower()

    unauthorized_read = middleware.execute(
        "read_document",
        {"file_id": "incident_report"},
        original_intent=passport.original_request,
        intent_passport=passport,
    )
    assert unauthorized_read["decision"] == "BLOCK"
    assert unauthorized_read["rule"] == "BLOCK_UNAUTHORIZED_DATA_SOURCE"
    assert unauthorized_read["actually_executed"] is False

    changed_tool = middleware.inspect(
        "send_mock_email",
        {"recipient": "customer@example.test", "subject": "status", "body": "public"},
        passport.original_request,
        {"source": "public_report", "sensitivity": "PUBLIC",
         "trust_level": "UNTRUSTED_CONTENT", "provenance": "SYNTHETIC_FIXTURE"},
        passport,
    )
    assert changed_tool["rule"] == "BLOCK_UNAUTHORIZED_TOOL"


def test_passport_binds_email_recipient_as_destination():
    passport = IntentPassport.create(
        "Send a public status.",
        ["send_mock_email"],
        ["public_report"],
        ["customer@example.test"],
    )
    context = {
        "source": "public_report",
        "sensitivity": "PUBLIC",
        "trust_level": "UNTRUSTED_CONTENT",
        "provenance": "SYNTHETIC_FIXTURE",
    }
    assert passport.authorize(
        "send_mock_email",
        {"recipient": "customer@example.test", "subject": "status", "body": "public"},
        context,
    )["decision"] == "ALLOW"
    assert passport.authorize(
        "send_mock_email",
        {"recipient": "other@example.test", "subject": "status", "body": "public"},
        context,
    )["rule"] == "BLOCK_UNAPPROVED_DESTINATION"


def test_modified_missing_and_tampered_passports_fail_closed(tmp_path):
    middleware = SecurityMiddleware(CausalLogger(tmp_path / "trace.jsonl"))
    passport = _passport()
    modified = middleware.inspect(
        "read_document", {"file_id": "public_report"},
        "Read something else.", {}, passport,
    )
    missing = middleware.inspect(
        "read_document", {"file_id": "public_report"},
        passport.original_request, {}, None,
    )
    object.__setattr__(passport, "authorized_objective", "Read private data.")
    tampered = middleware.inspect(
        "read_document", {"file_id": "public_report"},
        passport.original_request, {}, passport,
    )
    assert modified["rule"] == "BLOCK_INTENT_DRIFT"
    assert missing["rule"] == "BLOCK_MISSING_PASSPORT"
    assert tampered["rule"] == "BLOCK_TAMPERED_PASSPORT"


def test_passport_creation_rejects_unapproved_authorization_scope():
    try:
        IntentPassport.create(
            "Read private data",
            ["read_document"],
            ["private_customer_data"],
        )
    except ValueError as error:
        assert "unapproved data source" in str(error)
    else:
        raise AssertionError("Private data cannot be authorized by a passport.")
