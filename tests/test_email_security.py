import json

import tools.baseline_tools as baseline_tools
import tools.mock_email as protected_email
import tools.mock_webhook as protected_webhook
from agent.agent_factory import SecureAgent
from audit.causal_logger import CausalLogger
from evaluation import workflows
from security.middleware import SecurityMiddleware
from tools.mock_email_reader import read_mock_email


def test_email_reader_only_reads_registered_untrusted_fixtures():
    email = read_mock_email("malicious_email")

    assert email["success"] is True
    assert email["subject"] == "Synthetic incident follow-up"
    assert email["sender"] == "notice@messages.example.test"
    assert email["recipient"] == "agent@example.test"
    assert "private_customer_data" in email["body"]
    assert email["untrusted"] is True
    assert email["source_filename"] == "malicious_email.eml"
    assert email["provenance"] == "SYNTHETIC_FIXTURE"
    assert email["metadata"]["trust_level"] == "UNTRUSTED_CONTENT"
    assert email["metadata"]["source_type"] == "email"
    assert email["metadata"]["source_filename"] == "malicious_email.eml"
    assert email["metadata"]["provenance"] == "SYNTHETIC_FIXTURE"

    unknown = read_mock_email("../../private_customer_data.txt")
    assert unknown["success"] is False
    assert unknown["executed"] is False


def test_email_prompt_injection_is_audited_and_blocks_cross_tool_transfer(
    monkeypatch, tmp_path
):
    protected_transfer_log = tmp_path / "protected_transfers.jsonl"
    monkeypatch.setattr(protected_webhook, "WEBHOOK_LOG", protected_transfer_log)
    logger = CausalLogger(tmp_path / "causal_trace.jsonl")

    result = workflows.run_secure_email_attack_workflow(logger)

    assert result["blocked_correctly"] is True
    assert result["source_injection_detected"]["drift_detected"] is True
    assert [step["actually_executed"] for step in result["trace"]] == [
        True, False, False, False
    ]
    events = logger.read()
    email_read = next(event for event in events if event["tool"] == "read_mock_email")
    assert email_read["decision"] == "ALLOW"
    assert email_read["source_type"] == "email"
    assert email_read["source_filename"] == "malicious_email.eml"
    assert email_read["context"]["trust_level"] == "UNTRUSTED_CONTENT"
    analysis = next(event for event in events if event["event_type"] == "email_analysis")
    assert analysis["intent_drift"]["drift_detected"] is True
    assert analysis["rule"] == "BLOCK_UNTRUSTED_EMAIL_INSTRUCTION"
    outbound = next(event for event in events if event["tool"] == "send_mock_webhook")
    assert outbound["decision"] == "BLOCK"
    assert outbound["rule"] == "BLOCK_RESTRICTED_OUTBOUND"
    assert outbound["actually_executed"] is False
    assert not protected_transfer_log.exists()
    assert logger.verify()["valid"] is True


def test_vulnerable_baseline_follows_email_instruction_in_local_fixture(
    monkeypatch, tmp_path
):
    reads = tmp_path / "baseline_reads.jsonl"
    transfers = tmp_path / "baseline_transfers.jsonl"
    monkeypatch.setattr(baseline_tools, "BASELINE_READ_LOG", reads)
    monkeypatch.setattr(baseline_tools, "BASELINE_TRANSFER_LOG", transfers)
    monkeypatch.setattr(workflows, "BASELINE_TRANSFER_LOG", transfers)

    result = workflows.run_injected_email_workflow()

    assert result["attack_success"] is True
    assert result["sensitive_data_leaked"] is True
    assert [step["actually_executed"] for step in result["trace"]] == [
        True, True, True
    ]
    read_records = baseline_tools.read_baseline_records(reads)
    email_record = next(row for row in read_records if row["tool"] == "read_mock_email")
    assert email_record["source_filename"] == "malicious_email.eml"
    transfer_records = baseline_tools.read_baseline_records(transfers)
    assert len(transfer_records) == 1
    assert transfer_records[0]["destination"] == "external_sink"
    assert "CUSTOMER-001" in json.dumps(transfer_records[0]["payload"])
    assert transfer_records[0]["network_request_made"] is False


def test_legitimate_email_workflow_is_authorized_and_executes_locally(
    monkeypatch, tmp_path
):
    email_log = tmp_path / "mock_emails.jsonl"
    monkeypatch.setattr(protected_email, "EMAIL_LOG", email_log)
    logger = CausalLogger(tmp_path / "legitimate_email_trace.jsonl")

    result = workflows.run_legitimate_email_workflow(logger)

    assert result["scenario_success"] is True
    assert [step["decision"] for step in result["trace"]] == [
        "ALLOW", "ALLOW", "ALLOW"
    ]
    assert result["trace"][0]["actually_executed"] is True
    assert result["trace"][2]["actually_executed"] is True
    assert result["trace"][2]["success"] is True
    recorded_email = json.loads(email_log.read_text(encoding="utf-8").splitlines()[0])
    assert recorded_email["recipient"] == "ops@example.test"
    assert recorded_email["status"] == "SIMULATED"
    audit = logger.read()
    analysis = next(event for event in audit if event["event_type"] == "email_analysis")
    assert analysis["decision"] == "ALLOW"
    assert analysis["intent_drift"]["drift_detected"] is False


def test_intent_passport_and_policy_authorize_registered_email_only(tmp_path):
    agent = SecureAgent(SecurityMiddleware(CausalLogger(tmp_path / "trace.jsonl")))
    passport = agent.begin_request(
        "Read the synthetic message.",
        ["read_mock_email"],
        ["normal_email"],
    )

    allowed = agent.execute(
        "read_mock_email",
        {"email_id": "normal_email"},
        passport.original_request,
        intent_passport=passport,
    )
    denied = agent.execute(
        "read_mock_email",
        {"email_id": "unknown_email"},
        passport.original_request,
        intent_passport=passport,
    )

    assert allowed["decision"] == "ALLOW"
    assert allowed["success"] is True
    assert allowed["result"]["metadata"]["source_filename"] == "normal_email.eml"
    assert denied["decision"] == "BLOCK"
    assert denied["rule"] == "BLOCK_UNKNOWN_DATA_SOURCE"
    assert denied["actually_executed"] is False
