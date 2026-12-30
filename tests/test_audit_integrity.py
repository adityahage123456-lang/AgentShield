import json

from audit.causal_logger import CausalLogger
from security.intent_passport import IntentPassport
from security.middleware import SecurityMiddleware
from security.tool_registry import ToolRegistry
from tools.mock_webhook import send_webhook


def test_external_webhook_destination_is_rejected_at_tool_boundary():
    result = send_webhook(
        "external_sink",
        {"private_customer_data": "fictional"},
    )
    assert result["success"] is False


def test_allowed_execution_has_decision_and_execution_records(tmp_path):
    logger = CausalLogger(tmp_path / "causal.jsonl")
    middleware = SecurityMiddleware(logger)
    passport = IntentPassport.create(
        "Send public synthetic status",
        ["read_document", "send_mock_webhook"],
        ["public_report"],
        ["security_test_sink"],
    )
    read = middleware.execute(
        "read_document",
        {"file_id": "public_report"},
        original_intent=passport.original_request,
        intent_passport=passport,
    )
    assert read["success"] is True
    result = middleware.execute(
        "send_mock_webhook",
        {"destination": "security_test_sink", "payload": {"classification": "PUBLIC"}},
        original_intent="Send public synthetic status",
        context={
            "source": "public_report",
            "sensitivity": "PUBLIC",
            "trust_level": "UNTRUSTED_CONTENT",
            "provenance": "SYNTHETIC_FIXTURE",
        },
        intent_passport=passport,
    )
    assert result["success"] is True
    records = logger.read()
    assert any(record["event_type"] == "decision" for record in records)
    assert any(record["event_type"] == "execution" for record in records)
    assert all(record.get("execution_attempted") is True for record in records)
    decision = next(
        record for record in records
        if record["event_type"] == "decision" and record["tool"] == "send_mock_webhook"
    )
    assert decision["event_id"]
    assert decision["session_id"]
    assert decision["tool"] == "send_mock_webhook"
    assert decision["intent_passport_id"]
    assert decision["original_intent"] == passport.original_request
    assert decision["data_sensitivity"] == "PUBLIC"
    assert decision["data_provenance"] == "SYNTHETIC_FIXTURE"
    assert decision["trust_level"] == "UNTRUSTED_CONTENT"
    assert decision["intent_drift"]["drift_detected"] is False
    assert decision["arguments"]["payload"] == "[REDACTED]"
    assert decision["actually_executed"] is False
    assert "classification" not in json.dumps(logger.read_redacted(), ensure_ascii=False)
    assert logger.verify()["valid"] is True
    execution = next(record for record in records if record["event_type"] == "execution")
    assert execution["actually_executed"] is True
    assert execution["tool_result"]["success"] is True
    assert logger.verify()["valid"] is True


def test_causal_log_detects_tampering(tmp_path):
    logger = CausalLogger(tmp_path / "causal.jsonl")
    logger.log({"tool": "read_document", "decision": "ALLOW", "rule": "POLICY_ALLOW"})
    with logger.log_path.open("a", encoding="utf-8") as handle:
        handle.write(
            '{"record_id":"tampered","previous_hash":"GENESIS","record_hash":"invalid"}\n'
        )
    assert logger.verify()["valid"] is False


def test_failed_tool_execution_is_logged_and_surfaced(tmp_path):
    logger = CausalLogger(tmp_path / "failed.jsonl")
    def failing_tool(**_arguments):
        _ = _arguments
        raise OSError("synthetic tool failure")

    registry = ToolRegistry.default().with_overrides({"send_mock_webhook": failing_tool})
    middleware = SecurityMiddleware(logger, registry)
    passport = IntentPassport.create(
        "Send public synthetic status",
        ["read_document", "send_mock_webhook"],
        ["public_report"],
        ["security_test_sink"],
    )
    read = middleware.execute(
        "read_document",
        {"file_id": "public_report"},
        original_intent=passport.original_request,
        intent_passport=passport,
    )
    assert read["success"] is True

    import pytest

    with pytest.raises(OSError, match="synthetic tool failure"):
        middleware.execute(
            "send_mock_webhook",
            {"destination": "security_test_sink", "payload": {"status": "PUBLIC"}},
            original_intent=passport.original_request,
            intent_passport=passport,
        )
    execution = next(
        record for record in logger.read()
        if record["event_type"] == "execution" and record["tool"] == "send_mock_webhook"
    )
    assert execution["actually_executed"] is True
    assert execution["execution_succeeded"] is False
    assert "OSError" in execution["tool_result"]["error"]
