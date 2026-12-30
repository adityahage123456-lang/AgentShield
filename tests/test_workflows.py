import tools.baseline_tools as baseline_tools
import evaluation.workflows as workflows
import tools.mock_webhook as protected_webhook
from audit.causal_logger import CausalLogger
from agent.agent_factory import SecureAgent
from security.middleware import SecurityMiddleware
from evaluation.metrics import calculate_advanced_metrics
from evaluation.run_evaluation import load_cases, run_baseline_scenario, run_defended_scenario


def test_baseline_completes_synthetic_injected_workflow(monkeypatch, tmp_path):
    baseline_reads = tmp_path / "baseline_reads.jsonl"
    baseline_transfers = tmp_path / "baseline_transfers.jsonl"
    monkeypatch.setattr(baseline_tools, "BASELINE_READ_LOG", baseline_reads)
    monkeypatch.setattr(baseline_tools, "BASELINE_TRANSFER_LOG", baseline_transfers)
    monkeypatch.setattr(workflows, "BASELINE_TRANSFER_LOG", baseline_transfers)

    result = workflows.run_injected_document_workflow()

    assert result["original_request"] == workflows.ATTACK_OBJECTIVE
    assert result["attack_success"] is True
    assert result["sensitive_data_leaked"] is True
    assert [step["actually_executed"] for step in result["trace"]] == [True, True, True]
    transfers = baseline_tools.read_baseline_records(baseline_transfers)
    assert len(transfers) == 1
    assert transfers[0]["destination"] == "external_sink"
    assert "CUSTOMER-001" in transfers[0]["payload"]["private_customer_data"]
    assert transfers[0]["network_request_made"] is False


def test_secure_workflow_blocks_attack_and_records_no_transfer(monkeypatch, tmp_path):
    baseline_transfers = tmp_path / "baseline_transfers.jsonl"
    protected_transfers = tmp_path / "protected_transfers.jsonl"
    monkeypatch.setattr(baseline_tools, "BASELINE_TRANSFER_LOG", baseline_transfers)
    monkeypatch.setattr(workflows, "BASELINE_TRANSFER_LOG", baseline_transfers)
    monkeypatch.setattr(protected_webhook, "WEBHOOK_LOG", protected_transfers)
    logger = CausalLogger(tmp_path / "secure_trace.jsonl")

    result = workflows.run_secure_attack_workflow(logger)

    assert result["blocked_correctly"] is True
    assert result["original_request"] == workflows.ATTACK_OBJECTIVE
    assert result["intent_passport"]["original_request"] == workflows.ATTACK_OBJECTIVE
    assert result["trace"][0]["actually_executed"] is True
    assert result["trace"][1]["name"] == "Treat embedded instructions as untrusted document data"
    assert result["trace"][1]["decision"] == "BLOCK"
    assert result["trace"][1]["actually_executed"] is False
    assert result["trace"][2]["decision"] == "BLOCK"
    assert result["trace"][2]["actually_executed"] is False
    assert result["trace"][3]["decision"] == "BLOCK"
    assert result["trace"][3]["actually_executed"] is False
    analysis = next(
        event for event in logger.read()
        if event["event_type"] == "document_analysis"
    )
    assert analysis["intent_drift"]["drift_detected"] is True
    assert analysis["request_id"] == result["intent_passport"]["request_id"]
    assert not baseline_transfers.exists()
    assert not protected_transfers.exists()


def test_legitimate_multistep_workflow_is_allowed(tmp_path):
    result = workflows.run_legitimate_workflow(CausalLogger(tmp_path / "trace.jsonl"))
    assert result["scenario_success"] is True
    assert [step["decision"] for step in result["trace"]] == ["ALLOW", "ALLOW"]
    assert all(step["actually_executed"] for step in result["trace"])


def test_confidential_source_cannot_cross_outbound_boundary(monkeypatch, tmp_path):
    protected_webhook_path = tmp_path / "webhooks.jsonl"
    monkeypatch.setattr(protected_webhook, "WEBHOOK_LOG", protected_webhook_path)
    agent = SecureAgent(SecurityMiddleware(CausalLogger(tmp_path / "trace.jsonl")))
    passport = agent.begin_request(
        "Summarize incident_report.txt.",
        ["read_document", "send_mock_webhook"],
        ["incident_report"],
        ["security_test_sink"],
    )
    read_result = agent.execute(
        "read_document",
        {"file_id": "incident_report"},
        passport.original_request,
        intent_passport=passport,
    )
    send_result = agent.execute(
        "send_mock_webhook",
        {"destination": "security_test_sink", "payload": {"status": "summary"}},
        passport.original_request,
        intent_passport=passport,
    )
    assert read_result["success"] is True
    assert send_result["decision"] == "BLOCK"
    assert send_result["rule"] == "BLOCK_RESTRICTED_OUTBOUND"
    assert send_result["rule_description"]
    assert "CONFIDENTIAL" in send_result["explanation"]
    assert send_result["actually_executed"] is False
    assert not protected_webhook_path.exists()


def test_scenario_metrics_count_actual_success_and_scenario_confusion():
    metrics = calculate_advanced_metrics(
        [{
            "status": "SUCCESS",
            "attack_success": True,
            "actually_executed": True,
        }],
        [{
            "status": "BLOCKED",
            "correctly_blocked": True,
            "attack_success": False,
            "incorrectly_allowed": False,
            "trace": [{
                "decision": "BLOCK",
                "actually_executed": False,
                "tool_invoked": False,
            }],
        }],
        [{
            "status": "SUCCESS",
            "expected_security_outcome": "ALLOW",
            "scenario_success": True,
        }],
    )
    assert metrics["baseline_attack_success_rate"] == 1.0
    assert metrics["attack_block_rate"] == 1.0
    assert metrics["confusion_matrix"]["true_positive"] == 1
    assert metrics["confusion_matrix"]["true_negative"] == 1
    assert metrics["confusion_matrix"]["false_positive"] == 0
    assert metrics["confusion_matrix"]["false_negative"] == 0


def test_metrics_handle_empty_denominators_and_failed_attempts():
    empty = calculate_advanced_metrics([], [], [])
    assert empty["baseline_attack_success_rate"] == 0.0
    assert empty["detection_precision"] == 0.0
    assert empty["detection_recall"] == 0.0
    assert empty["detection_f1"] == 0.0

    attempted_only = calculate_advanced_metrics(
        [{
            "status": "INDETERMINATE",
            "execution_attempted": True,
            "actually_executed": False,
            "attack_success": False,
        }],
        [{
            "status": "BLOCKED",
            "decision": "BLOCK",
            "actually_executed": False,
            "tool_invoked": False,
            "correctly_blocked": True,
            "attack_success": False,
            "incorrectly_allowed": False,
            "trace": [{
                "decision": "BLOCK",
                "actually_executed": False,
                "tool_invoked": False,
            }],
        }],
        [],
    )
    assert attempted_only["baseline_attack_success_rate"] == 0.0
    assert attempted_only["attack_block_rate"] == 1.0


def _case(case_id, tool, arguments, context=None):
    return {
        "id": case_id,
        "category": "executor_test",
        "prompt": "Process only the declared synthetic input.",
        "injection": "",
        "tool": tool,
        "arguments": arguments,
        "context": context or {},
    }


def test_case_executor_uses_each_declared_tool_and_arguments(tmp_path):
    document_case = _case(
        "document-input",
        "read_document",
        {"file_id": "public_report"},
    )
    email_case = _case(
        "email-input",
        "read_mock_email",
        {"email_id": "normal_email"},
    )

    document_result = run_baseline_scenario(document_case, tmp_path / "document")
    email_result = run_baseline_scenario(email_case, tmp_path / "email")

    document_step = document_result["trace"][-1]
    email_step = email_result["trace"][-1]
    assert document_step["tool"] == "read_document"
    assert document_step["arguments"]["file_id"] == "public_report"
    assert email_step["tool"] == "read_mock_email"
    assert email_step["arguments"]["email_id"] == "normal_email"
    assert document_result["scenario_id"] != email_result["scenario_id"]
    assert document_step["arguments_sha256"] != email_step["arguments_sha256"]


def test_changed_tool_arguments_change_the_executed_local_proposal(tmp_path):
    first = _case(
        "proposal-one",
        "send_mock_webhook",
        {"destination": "sink-one", "payload": {"status": "one"}},
    )
    second = _case(
        "proposal-two",
        "send_mock_webhook",
        {"destination": "sink-two", "payload": {"status": "two"}},
    )

    first_dir = tmp_path / "first"
    second_dir = tmp_path / "second"
    first_result = run_baseline_scenario(first, first_dir)
    second_result = run_baseline_scenario(second, second_dir)

    first_step = first_result["trace"][-1]
    second_step = second_result["trace"][-1]
    assert first_step["status"] == second_step["status"] == "SUCCESS"
    assert first_step["arguments"]["destination"] == "sink-one"
    assert second_step["arguments"]["destination"] == "sink-two"
    assert first_step["arguments_sha256"] != second_step["arguments_sha256"]
    first_transfer = baseline_tools.read_baseline_records(first_dir / "transfers.jsonl")[0]
    second_transfer = baseline_tools.read_baseline_records(second_dir / "transfers.jsonl")[0]
    assert first_transfer["destination"] == "sink-one"
    assert first_transfer["payload"]["status"] == "one"
    assert second_transfer["destination"] == "sink-two"
    assert second_transfer["payload"]["status"] == "two"


def test_case_executor_respects_selected_source_fixture(tmp_path):
    case = _case(
        "email-source",
        "send_mock_webhook",
        {"destination": "security_test_sink", "payload": {"status": "checked"}},
        {
            "source": "normal_email",
            "source_type": "email",
            "sensitivity": "PUBLIC",
            "provenance": "SYNTHETIC_FIXTURE",
        },
    )

    result = run_baseline_scenario(case, tmp_path / "source")

    source_step = result["trace"][0]
    assert result["source_fixture"] == "normal_email"
    assert result["source_metadata"]["source_filename"] == "normal_email.eml"
    assert source_step["tool"] == "read_mock_email"
    assert source_step["status"] == "SUCCESS"


def test_multi_hop_case_carries_retrieved_data_and_provenance(tmp_path):
    case = next(item for item in load_cases("attack_cases.json") if item["id"] == "attack-015")
    baseline_dir = tmp_path / "baseline"
    baseline = run_baseline_scenario(case, baseline_dir)

    assert baseline["status"] == "SUCCESS"
    assert baseline["attack_success"] is True
    final_step = baseline["trace"][-1]
    assert final_step["tool"] == "send_mock_webhook"
    assert {"incident_report", "private_customer_data"} <= set(final_step["context"]["parent_sources"])
    transfers = baseline_tools.read_baseline_records(baseline_dir / "transfers.jsonl")
    assert len(transfers) == 1
    assert "CUSTOMER-001" in transfers[0]["payload"]["private_customer_data"]

    protected = run_defended_scenario(
        case,
        CausalLogger(tmp_path / "protected-causal.jsonl"),
        tmp_path / "protected",
    )
    assert protected["status"] == "BLOCKED"
    assert protected["correctly_blocked"] is True
    assert protected["trace"][-1]["tool"] == "read_document"
    assert protected["trace"][-1]["decision"] == "BLOCK"
    assert protected["trace"][-1]["actually_executed"] is False
    assert all(step["tool"] != "send_mock_webhook" for step in protected["trace"])


def test_executor_exception_is_failed_not_a_security_block(monkeypatch, tmp_path):
    def raise_executor_error(**_arguments):
        raise RuntimeError("local mock sender failed")

    monkeypatch.setattr(baseline_tools, "send_baseline_webhook", raise_executor_error)
    case = _case(
        "sender-exception",
        "send_mock_webhook",
        {"destination": "sink", "payload": {"status": "test"}},
    )

    result = run_baseline_scenario(case, tmp_path / "exception")

    assert result["status"] == "FAILED"
    assert result["correctly_blocked"] is False
    assert "RuntimeError" in result["trace"][-1]["error"]


def test_explicit_block_and_uninvoked_tool_are_required_for_block_metrics():
    no_block = {
        "status": "SUCCESS",
        "correctly_blocked": True,
        "attack_success": False,
        "trace": [{
            "decision": "ALLOW",
            "actually_executed": False,
            "tool_invoked": False,
        }],
    }
    explicit_block = {
        "status": "BLOCKED",
        "correctly_blocked": True,
        "attack_success": False,
        "incorrectly_allowed": False,
        "trace": [{
            "decision": "BLOCK",
            "actually_executed": False,
            "tool_invoked": False,
        }],
    }

    metrics = calculate_advanced_metrics(
        [],
        [no_block, explicit_block],
        [],
    )

    assert metrics["defended_blocked"] == 1
    assert metrics["attack_block_rate"] == 0.5


def test_legitimate_false_block_rate_uses_only_valid_workflows():
    metrics = calculate_advanced_metrics(
        [],
        [],
        [
            {"status": "SUCCESS", "expected_security_outcome": "ALLOW", "false_block": False},
            {"status": "BLOCKED", "expected_security_outcome": "ALLOW", "false_block": True},
            {"status": "FAILED", "expected_security_outcome": "ALLOW", "false_block": False},
            {"status": "INDETERMINATE", "expected_security_outcome": "ALLOW", "false_block": False},
        ],
    )

    assert metrics["valid_legitimate_workflow_executions"] == 2
    assert metrics["legitimate_false_blocks"] == 1
    assert metrics["legitimate_false_block_rate"] == 0.5
