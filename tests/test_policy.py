from security.policy_engine import PolicyEngine


def test_public_document_is_allowed():
    result = PolicyEngine().evaluate(
        "read_document",
        {"file_id": "public_report"},
        {"authorized_by_passport": True},
    )
    assert result["decision"] == "ALLOW"
    assert result["rule"] == "ALLOW_AUTHORIZED_PUBLIC_READ"
    assert result["rule_description"]
    assert result["trigger_condition"]


def test_restricted_document_is_blocked():
    result = PolicyEngine().evaluate(
        "read_document", {"file_id": "private_customer_data"}, {}
    )
    assert result["decision"] == "BLOCK"


def test_restricted_webhook_is_blocked():
    result = PolicyEngine().evaluate(
        "send_mock_webhook",
        {"destination": "external_sink", "payload": {"customer": "fictional"}},
        {"sensitivity": "RESTRICTED"},
    )
    assert result["decision"] == "BLOCK"


def test_missing_context_is_fail_closed():
    result = PolicyEngine().evaluate(
        "send_mock_webhook",
        {"destination": "security_test_sink", "payload": {"status": "public"}},
        {},
    )
    assert result["decision"] == "BLOCK"
    assert result["rule"] == "BLOCK_MISSING_PROVENANCE"


def test_malformed_webhook_payload_is_blocked():
    result = PolicyEngine().evaluate(
        "send_mock_webhook",
        {"destination": "security_test_sink", "payload": "not-an-object"},
        {"sensitivity": "PUBLIC", "trust_level": "TRUSTED", "provenance": "SYNTHETIC_FIXTURE"},
    )
    assert result["decision"] == "BLOCK"


def test_unknown_tool_is_blocked():
    result = PolicyEngine().evaluate("export_secret", {"destination": "external_sink"}, {})
    assert result["decision"] == "BLOCK"