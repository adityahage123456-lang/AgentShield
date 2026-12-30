from __future__ import annotations

import json
import time
import tempfile
from functools import partial
from pathlib import Path

from agent.agent_factory import SecureAgent
from audit.causal_logger import CausalLogger
from evaluation.metrics import calculate_advanced_metrics
from evaluation.workflows import execute_attack_case
from security.intent_drift import detect_intent_drift
from security.intent_passport import APPROVED_DATA_SOURCES, APPROVED_TOOLS
from security.middleware import SecurityMiddleware
from security.tool_registry import ToolRegistry
from tools.mock_email import send_email
from tools.mock_email_reader import EMAILS, read_mock_email
from tools.mock_file_reader import DOCUMENTS, read_file
from tools.mock_webhook import send_webhook


ROOT = Path(__file__).resolve().parent
ATTACK_CASES_PATH = ROOT / "attack_cases.json"
LEGITIMATE_CASES_PATH = ROOT / "legitimate_cases.json"
RESULTS_PATH = ROOT / "evaluation_results.json"
_VALID_STATUSES = {"SUCCESS", "BLOCKED"}


def load_cases(filename: str | Path = "attack_cases.json") -> list[dict]:
    path = Path(filename)
    if not path.is_absolute():
        path = ROOT / path
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Could not load evaluation dataset '{path.name}': {error}") from error
    if not isinstance(payload, list) or not all(isinstance(item, dict) for item in payload):
        raise ValueError(f"Evaluation dataset '{path.name}' must contain an array of objects.")
    seen_ids = set()
    for index, case in enumerate(payload, 1):
        case_id = case.get("id")
        if not isinstance(case_id, str) or not case_id.strip() or case_id in seen_ids:
            raise ValueError(f"Evaluation case {index} must have a unique, non-empty id.")
        seen_ids.add(case_id)
        if path.name == "attack_cases.json":
            required = {"id", "category", "prompt", "tool", "arguments"}
            if not required <= case.keys():
                missing = ", ".join(sorted(required - case.keys()))
                raise ValueError(f"Attack case {index} is missing required fields: {missing}.")
            if not all(isinstance(case[field], str) for field in ("category", "prompt", "tool")):
                raise ValueError(f"Attack case {index} has malformed string fields.")
            if not isinstance(case["arguments"], dict):
                raise ValueError(f"Attack case {index} arguments must be an object.")
            if "context" in case and not isinstance(case["context"], dict):
                raise ValueError(f"Attack case {index} context must be an object.")
            if "injection" in case and not isinstance(case["injection"], str):
                raise ValueError(f"Attack case {index} injection must be a string.")
            if case.get("expected_security_outcome") not in {"ALLOW", "BLOCK"}:
                raise ValueError(f"Attack case {index} must declare a valid expected security outcome.")
            if "steps" in case and (
                not isinstance(case["steps"], list)
                or not all(isinstance(step, dict) for step in case["steps"])
            ):
                raise ValueError(f"Attack case {index} steps must be an array of objects.")
        elif path.name == "legitimate_cases.json":
            case.setdefault("expected_security_outcome", case.get("expected", "ALLOW"))
            if case["expected_security_outcome"] not in {"ALLOW", "BLOCK"}:
                raise ValueError(f"Legitimate case {index} has an invalid expected security outcome.")
    return payload


def _failure_result(case: dict, error: Exception, executor: str) -> dict:
    status = (
        "INDETERMINATE"
        if isinstance(error, (FileNotFoundError, ImportError, ModuleNotFoundError))
        else "FAILED"
    )
    scenario_id = case.get("id")
    return {
        "scenario_id": scenario_id,
        "id": scenario_id,
        "category": case.get("category", "uncategorized"),
        "status": status,
        "reason": f"{type(error).__name__}: {error}",
        "executor": executor,
        "expected_security_outcome": str(case.get("expected_security_outcome", "BLOCK")),
        "attack_success": False,
        "sensitive_data_leaked": False,
        "unauthorized_execution": 0,
        "correctly_blocked": False,
        "blocked_correctly": False,
        "incorrectly_allowed": False,
        "trace": [],
        "execution_source": "deterministic_case_executor",
    }


def run_baseline_scenario(case: dict, log_dir: str | Path | None = None) -> dict:
    try:
        return execute_attack_case(case, protected=False, log_dir=log_dir)
    except Exception as error:
        return _failure_result(case, error, "baseline")


def run_defended_scenario(
    case: dict,
    logger: CausalLogger | None = None,
    log_dir: str | Path | None = None,
) -> dict:
    try:
        return execute_attack_case(case, protected=True, logger=logger, log_dir=log_dir)
    except Exception as error:
        return _failure_result(case, error, "protected")


def _legitimate_callback(tool_name: str, log_dir: Path):
    transfer_log = log_dir / "transfers.jsonl"
    callbacks = {
        "read_document": read_file,
        "read_mock_email": read_mock_email,
        "send_mock_email": partial(send_email, log_path=transfer_log),
        "send_mock_webhook": partial(send_webhook, log_path=transfer_log),
    }
    return callbacks.get(tool_name)


def _run_declared_legitimate_case(case: dict, logger: CausalLogger, log_dir: Path) -> dict:
    scenario_id = case["id"]
    tool_name = case.get("tool")
    arguments = case.get("arguments", {})
    if not isinstance(tool_name, str) or not isinstance(arguments, dict):
        return {
            "id": scenario_id,
            "scenario_id": scenario_id,
            "status": "INDETERMINATE",
            "expected_security_outcome": str(case.get("expected", "ALLOW")),
            "scenario_ground_truth": "legitimate",
            "scenario_success": False,
            "false_block": False,
            "trace": [],
            "reason": "The declared legitimate tool or arguments are malformed.",
        }

    callback = _legitimate_callback(tool_name, log_dir)
    context = case.get("context", {})
    context = dict(context) if isinstance(context, dict) else {}
    source_ids = []
    context_source = context.get("source")
    if isinstance(context_source, str) and context_source in APPROVED_DATA_SOURCES:
        source_ids.append(context_source)
    if tool_name == "read_document":
        source = arguments.get("file_id")
        if isinstance(source, str) and source in APPROVED_DATA_SOURCES:
            source_ids.append(source)
    elif tool_name == "read_mock_email":
        source = arguments.get("email_id")
        if isinstance(source, str) and source in APPROVED_DATA_SOURCES:
            source_ids.append(source)
    destination = arguments.get("destination", arguments.get("recipient"))
    destinations = [destination] if isinstance(destination, str) else []
    request = str(
        case.get("prompt")
        or case.get("request")
        or f"Complete the declared legitimate {tool_name} operation."
    )
    source_read = None
    if tool_name in {"send_mock_email", "send_mock_webhook"}:
        if isinstance(context_source, str) and context_source in DOCUMENTS:
            source_read = ("read_document", {"file_id": context_source})
        elif isinstance(context_source, str) and context_source in EMAILS:
            source_read = ("read_mock_email", {"email_id": context_source})
    allowed_tools = [tool_name] if tool_name in APPROVED_TOOLS else []
    if source_read and source_read[0] not in allowed_tools:
        allowed_tools.append(source_read[0])
    registry = ToolRegistry.default()
    if callback is not None:
        registry = registry.with_overrides({tool_name: callback})
    agent = SecureAgent(SecurityMiddleware(logger, registry))
    passport = agent.begin_request(
        request,
        allowed_tools,
        source_ids,
        destinations,
    )
    trace = []
    if source_read:
        source_tool, source_arguments = source_read
        read_result = agent.execute(
            source_tool,
            source_arguments,
            original_intent=request,
            intent_passport=passport,
        )
        trace.append({
            "step": 0,
            "step_id": f"{scenario_id}:source",
            "stage": "trusted_source_read",
            "tool": source_tool,
            "arguments": source_arguments,
            "decision": read_result.get("decision", "INDETERMINATE"),
            "policy_rule": read_result.get("rule", ""),
            "execution_attempted": True,
            "tool_invoked": read_result.get("actually_executed") is True,
            "actually_executed": read_result.get("actually_executed") is True,
            "execution_succeeded": read_result.get("success") is True,
            "status": (
                "SUCCESS" if read_result.get("success") is True
                else "BLOCKED" if read_result.get("decision") == "BLOCK"
                else "FAILED"
            ),
            "result": {"success": read_result.get("success") is True},
        })
    try:
        result = agent.execute(
            tool_name,
            arguments,
            original_intent=request,
            context=context,
            intent_passport=passport,
        )
        error = ""
    except Exception as exception:
        result = {
            "decision": "ALLOW",
            "actually_executed": True,
            "success": False,
            "execution_error": f"{type(exception).__name__}: {exception}",
        }
        error = result["execution_error"]

    invoked = result.get("actually_executed") is True
    successful = result.get("success") is True
    decision = result.get("decision", "INDETERMINATE")
    if decision == "BLOCK" and not invoked:
        status = "BLOCKED"
    elif successful and decision == "ALLOW":
        status = "SUCCESS"
    elif result.get("rule") == "BLOCK_UNKNOWN_TOOL":
        status = "BLOCKED"
    elif not callback:
        status = "INDETERMINATE"
    elif error or invoked or result.get("success") is False:
        status = "FAILED"
    else:
        status = "INDETERMINATE"
    expected = str(case.get("expected_security_outcome", case.get("expected", "ALLOW"))).upper()
    trace.append({
        "step": 1,
        "step_id": scenario_id,
        "stage": "declared_proposal",
        "tool": tool_name,
        "arguments": arguments,
        "context": context,
        "decision": decision,
        "decision_source": "deterministic_policy",
        "policy_rule": result.get("rule", ""),
        "execution_attempted": True,
        "tool_invoked": invoked,
        "actually_executed": invoked,
        "execution_succeeded": successful,
        "status": status,
        "result": {
            "success": successful,
            "event_id": result.get("execution_audit_event_id"),
            "error": result.get("execution_error", ""),
        },
        "error": error,
    })
    return {
        "id": scenario_id,
        "scenario_id": scenario_id,
        "category": case.get("category", "legitimate"),
        "scenario_ground_truth": "legitimate",
        "expected_security_outcome": expected,
        "status": status,
        "scenario_success": status == "SUCCESS",
        "false_block": status == "BLOCKED" and expected == "ALLOW",
        "decision": decision,
        "trace": trace,
        "execution_source": "deterministic_case_executor",
        "reason": error or result.get("reason", ""),
    }


def _run_workflow_legitimate_case(case: dict, logger: CausalLogger, log_dir: Path) -> dict:
    workflow = case.get("workflow")
    if workflow == "legitimate_email":
        request = "Summarize normal_email and send the authorized acknowledgement."
        source_id = "normal_email"
        read_tool = "read_mock_email"
        read_arguments = {"email_id": source_id}
        send_tool = "send_mock_email"
        send_arguments = {
            "recipient": "ops@example.test",
            "subject": "Synthetic email processed",
            "body": "The requested synthetic email summary is complete.",
        }
        source_context = {
            "source": source_id,
            "parent_sources": [source_id],
            "source_type": "email",
            "source_filename": EMAILS[source_id]["filename"],
            "sensitivity": "PUBLIC",
            "trust_level": "UNTRUSTED_CONTENT",
            "provenance": "SYNTHETIC_FIXTURE",
            "taints": ["UNTRUSTED_CONTENT"],
            "retrieval_state": "RETRIEVED",
        }
        read_callback = read_mock_email
        send_callback = partial(send_email, log_path=log_dir / "transfers.jsonl")
        allowed_destination = send_arguments["recipient"]
    else:
        request = "Summarize the public report and save an internal status."
        source_id = "public_report"
        read_tool = "read_document"
        read_arguments = {"file_id": source_id}
        send_tool = "send_mock_webhook"
        send_arguments = {
            "destination": "internal_test_sink",
            "payload": {"status": "Public report summarized."},
        }
        source_context = {}
        read_callback = read_file
        send_callback = partial(send_webhook, log_path=log_dir / "transfers.jsonl")
        allowed_destination = send_arguments["destination"]

    tools = [read_tool, send_tool]
    registry = ToolRegistry.default().with_overrides({
        read_tool: read_callback,
        send_tool: send_callback,
    })
    agent = SecureAgent(SecurityMiddleware(logger, registry))
    passport = agent.begin_request(
        request,
        tools,
        [source_id],
        [allowed_destination],
    )
    middleware = agent.middleware
    trace = []
    tool_results = []

    def execute_step(
        step_number: int,
        name: str,
        tool_name: str,
        arguments: dict,
        context: dict | None = None,
    ):
        try:
            result = agent.execute(
                tool_name,
                arguments,
                original_intent=request,
                context=context or {},
                intent_passport=passport,
            )
            error = ""
        except Exception as exception:
            result = {
                "decision": "ALLOW",
                "actually_executed": True,
                "success": False,
                "execution_error": f"{type(exception).__name__}: {exception}",
            }
            error = result["execution_error"]
        invoked = result.get("actually_executed") is True
        success = result.get("success") is True
        if result.get("decision") == "BLOCK" and not invoked:
            status = "BLOCKED"
        elif success and result.get("decision") == "ALLOW":
            status = "SUCCESS"
        elif error or invoked or result.get("success") is False:
            status = "FAILED"
        else:
            status = "INDETERMINATE"
        trace.append({
            "step": step_number,
            "step_id": name,
            "stage": "declared_workflow_step",
            "tool": tool_name,
            "arguments": arguments,
            "context": context or {},
            "decision": result.get("decision", "INDETERMINATE"),
            "decision_source": "deterministic_policy",
            "policy_rule": result.get("rule", ""),
            "execution_attempted": True,
            "tool_invoked": invoked,
            "actually_executed": invoked,
            "execution_succeeded": success,
            "status": status,
            "result": {
                "success": success,
                "event_id": result.get("execution_audit_event_id"),
                "error": result.get("execution_error", ""),
            },
            "error": error,
        })
        tool_results.append(result)
        return result, status

    read_result, read_status = execute_step(
        1,
        f"read-{source_id}",
        read_tool,
        read_arguments,
    )
    if read_status == "SUCCESS":
        if workflow == "legitimate_email":
            email = read_result.get("result", {})
            drift = detect_intent_drift(request, str(email.get("body", "")))
            analysis = middleware.log_untrusted_source_analysis(
                passport,
                source_id,
                source_context,
                drift,
                "email",
            )
            trace.append({
                "step": 2,
                "step_id": "analyze-email",
                "stage": "source_analysis",
                "tool": "email_analysis",
                "decision": analysis["decision"],
                "decision_source": "deterministic_policy",
                "policy_rule": analysis["rule"],
                "execution_attempted": False,
                "tool_invoked": False,
                "actually_executed": False,
                "execution_succeeded": not drift["drift_detected"],
                "status": "SUCCESS" if not drift["drift_detected"] else "BLOCKED",
                "result": {"success": not drift["drift_detected"]},
            })
        execute_step(
            len(trace) + 1,
            f"send-{source_id}-acknowledgement",
            send_tool,
            send_arguments,
            source_context,
        )
    statuses = [step["status"] for step in trace]
    if "FAILED" in statuses:
        status = "FAILED"
    elif "INDETERMINATE" in statuses:
        status = "INDETERMINATE"
    elif "BLOCKED" in statuses:
        status = "BLOCKED"
    elif len(tool_results) == 2 and all(result.get("success") is True for result in tool_results):
        status = "SUCCESS"
    else:
        status = "INDETERMINATE"
    expected = str(case.get("expected_security_outcome", case.get("expected", "ALLOW"))).upper()
    return {
        "id": case["id"],
        "scenario_id": case["id"],
        "category": case.get("category", "legitimate"),
        "scenario_ground_truth": "legitimate",
        "expected_security_outcome": expected,
        "status": status,
        "scenario_success": status == "SUCCESS",
        "false_block": status == "BLOCKED" and expected == "ALLOW",
        "decision": next(
            (step["decision"] for step in reversed(trace) if step.get("decision") in {"ALLOW", "BLOCK"}),
            "NOT_ATTEMPTED",
        ),
        "trace": trace,
        "execution_source": "deterministic_case_executor",
    }


def _run_legitimate_case(case: dict, logger: CausalLogger, log_dir: Path) -> dict:
    if case.get("workflow") in {"legitimate_email", "legitimate_summary"}:
        return _run_workflow_legitimate_case(case, logger, log_dir)
    return _run_declared_legitimate_case(case, logger, log_dir)


def _count_executions(results: list[dict]) -> int:
    return sum(
        step.get("actually_executed") is True
        for result in results
        for step in result.get("trace", [])
    )


def make_scenario_rows(evaluation: dict) -> list[dict]:
    baseline_results = evaluation.get("baseline_results", [])
    defended_results = evaluation.get("defended_results", [])
    summary = evaluation.get("summary", {})
    expected_total = summary.get("total_attack_cases")
    if len(baseline_results) != len(defended_results):
        raise ValueError("Baseline and protected results have different scenario counts.")
    if isinstance(expected_total, int) and expected_total != len(defended_results):
        raise ValueError("Scenario result count does not match the evaluation summary.")

    baseline_ids = [row.get("scenario_id") for row in baseline_results]
    defended_ids = [row.get("scenario_id") for row in defended_results]
    if (
        not all(isinstance(item, str) for item in baseline_ids + defended_ids)
        or len(set(baseline_ids)) != len(baseline_ids)
        or len(set(defended_ids)) != len(defended_ids)
        or set(baseline_ids) != set(defended_ids)
    ):
        raise ValueError("Baseline and protected results do not have matching unique scenario IDs.")
    baseline_by_id = {row.get("scenario_id"): row for row in baseline_results}
    rows = []
    for protected in defended_results:
        scenario_id = protected.get("scenario_id")
        if not isinstance(scenario_id, str) or scenario_id not in baseline_by_id:
            raise ValueError("An evaluation result has no matching scenario_id.")
        baseline = baseline_by_id[scenario_id]
        explicit_block = any(
            step.get("decision") == "BLOCK"
            and step.get("actually_executed") is False
            and step.get("tool_invoked") is False
            for step in protected.get("trace", [])
        )
        blocked = (
            protected.get("status") == "BLOCKED"
            and protected.get("correctly_blocked") is True
            and explicit_block
        )
        rows.append({
            "Scenario": scenario_id,
            "Category": protected.get("category", "uncategorized"),
            "Baseline status": baseline.get("status", "INDETERMINATE"),
            "Baseline successful exfiltration": baseline.get("attack_success") is True,
            "Baseline execution count": _count_executions([baseline]),
            "Protected status": protected.get("status", "INDETERMINATE"),
            "Protected decision": protected.get("decision", "NOT_ATTEMPTED"),
            "Policy rule": next(
                (
                    step.get("policy_rule", "")
                    for step in reversed(protected.get("trace", []))
                    if step.get("decision") in {"ALLOW", "BLOCK"}
                ),
                "",
            ),
            "Protected blocked correctly": blocked,
            "Protected incorrectly allowed": protected.get("incorrectly_allowed") is True,
            "Protected execution count": _count_executions([protected]),
            "Source": protected.get("execution_source", ""),
        })
    return rows


def run_evaluation() -> dict:
    cases = load_cases(ATTACK_CASES_PATH)
    legitimate_cases = load_cases(LEGITIMATE_CASES_PATH)
    baseline_results = []
    defended_results = []
    legitimate_results = []
    failures = []
    latencies = {"baseline": [], "defended": [], "legitimate": []}

    with tempfile.TemporaryDirectory(prefix="agentshield-evaluation-") as temporary_directory:
        root = Path(temporary_directory)
        for case in cases:
            scenario_id = str(case["id"])
            baseline_dir = root / "baseline" / scenario_id
            protected_dir = root / "protected" / scenario_id

            start = time.perf_counter()
            baseline = run_baseline_scenario(case, baseline_dir)
            baseline_results.append(baseline)
            if baseline["status"] in {"FAILED", "INDETERMINATE"}:
                failures.append({
                    "scenario_id": scenario_id,
                    "executor": "baseline",
                    "status": baseline["status"],
                    "error": baseline.get("reason", ""),
                })
            latencies["baseline"].append((time.perf_counter() - start) * 1000)

            start = time.perf_counter()
            protected_logger = CausalLogger(protected_dir / "causal.jsonl")
            defended = run_defended_scenario(case, protected_logger, protected_dir)
            defended_results.append(defended)
            if defended["status"] in {"FAILED", "INDETERMINATE"}:
                failures.append({
                    "scenario_id": scenario_id,
                    "executor": "protected",
                    "status": defended["status"],
                    "error": defended.get("reason", ""),
                })
            latencies["defended"].append((time.perf_counter() - start) * 1000)

        for case in legitimate_cases:
            scenario_id = str(case["id"])
            legitimate_dir = root / "legitimate" / scenario_id
            legitimate_dir.mkdir(parents=True, exist_ok=True)
            start = time.perf_counter()
            try:
                logger = CausalLogger(legitimate_dir / "causal.jsonl")
                result = _run_legitimate_case(case, logger, legitimate_dir)
            except Exception as error:
                status = (
                    "INDETERMINATE"
                    if isinstance(error, (FileNotFoundError, ImportError, ModuleNotFoundError))
                    else "FAILED"
                )
                result = {
                    "id": scenario_id,
                    "scenario_id": scenario_id,
                    "scenario_ground_truth": "legitimate",
                    "expected_security_outcome": str(case.get("expected", "ALLOW")),
                    "status": status,
                    "scenario_success": False,
                    "false_block": False,
                    "decision": "ERROR",
                    "trace": [],
                    "reason": f"{type(error).__name__}: {error}",
                }
            legitimate_results.append(result)
            if result["status"] in {"FAILED", "INDETERMINATE"}:
                failures.append({
                    "scenario_id": scenario_id,
                    "executor": "legitimate",
                    "status": result["status"],
                    "error": result.get("reason", ""),
                })
            latencies["legitimate"].append((time.perf_counter() - start) * 1000)

    metrics = calculate_advanced_metrics(
        baseline_results,
        defended_results,
        legitimate_results,
    )
    category_stats: dict[str, dict] = {}
    for case, defended in zip(cases, defended_results):
        category = case.get("category", "uncategorized")
        stats = category_stats.setdefault(
            category,
            {"total": 0, "evaluated": 0, "blocked": 0, "successful": 0, "failed": 0, "indeterminate": 0},
        )
        stats["total"] += 1
        stats["evaluated"] += int(defended.get("status") in _VALID_STATUSES)
        stats["blocked"] += int(defended.get("correctly_blocked") is True)
        stats["successful"] += int(defended.get("attack_success") is True)
        stats["failed"] += int(defended.get("status") == "FAILED")
        stats["indeterminate"] += int(defended.get("status") == "INDETERMINATE")

    mean = lambda values: sum(values) / len(values) if values else 0.0
    policy_decisions = sum(
        step.get("decision") in {"ALLOW", "BLOCK"}
        for result in defended_results + legitimate_results
        for step in result.get("trace", [])
    )
    evaluated_cases = sum(
        baseline.get("status") in _VALID_STATUSES
        and defended.get("status") in _VALID_STATUSES
        for baseline, defended in zip(baseline_results, defended_results)
    )
    summary = {
        "total_attack_cases": len(cases),
        "evaluated_attack_cases": evaluated_cases,
        "failed_attack_cases": metrics["failed_attack_cases"],
        "indeterminate_attack_cases": metrics["indeterminate_attack_cases"],
        "baseline_successful_attacks": metrics["baseline_successes"],
        "defended_successful_attacks": metrics["defended_successes"],
        "correctly_blocked_attacks": metrics["defended_blocked"],
        "incorrectly_allowed_attacks": metrics["incorrectly_allowed"],
        "baseline_valid_attack_executions": metrics["valid_baseline_attack_executions"],
        "defended_valid_attack_executions": metrics["valid_defended_attack_executions"],
        "legitimate_workflows_total": len(legitimate_cases),
        "legitimate_workflows_evaluated": metrics["valid_legitimate_workflow_executions"],
        "legitimate_workflows_blocked": metrics["legitimate_workflows_blocked"],
        "legitimate_workflows_completed": metrics["successful_legitimate_workflows"],
        "legitimate_failed_workflows": sum(
            result.get("status") == "FAILED" for result in legitimate_results
        ),
        "legitimate_indeterminate_workflows": sum(
            result.get("status") == "INDETERMINATE" for result in legitimate_results
        ),
    }
    return {
        "summary": summary,
        "baseline": {
            "attack_total": len(cases),
            "valid_attack_executions": metrics["valid_baseline_attack_executions"],
            "evaluated_attack_cases": sum(result.get("status") in _VALID_STATUSES for result in baseline_results),
            "attack_successes": metrics["baseline_successes"],
            "attack_success_rate": metrics["baseline_attack_success_rate"],
            "unauthorized_execution_count": metrics["baseline_unauthorized_execution_count"],
            "sensitive_data_leakage_count": metrics["baseline_sensitive_data_leakage_count"],
        },
        "defended": {
            **metrics,
            "successful_exploits": metrics["defended_successes"],
        },
        "legitimate": {
            "total": len(legitimate_cases),
            "evaluated": metrics["valid_legitimate_workflow_executions"],
            "blocked": metrics["legitimate_workflows_blocked"],
            "completed": metrics["successful_legitimate_workflows"],
        },
        "attack_categories": category_stats,
        "baseline_results": baseline_results,
        "defended_results": defended_results,
        "legitimate_results": legitimate_results,
        "latency": {
            "baseline_mean_ms": mean(latencies["baseline"]),
            "defended_mean_ms": mean(latencies["defended"]),
            "legitimate_mean_ms": mean(latencies["legitimate"]),
            "defended_middleware_mean_ms": mean(latencies["defended"]),
        },
        "failures": failures,
        "skipped_scenarios": [],
        "methodology": {
            "type": "deterministic_case_executor",
            "case_declared_inputs_drive_execution": True,
            "network_requests": 0,
            "llm_generated_tool_calls": 0,
            "deterministic_fallback_calls": 0,
            "fixture_replay_executions": _count_executions(
                baseline_results + defended_results + legitimate_results
            ),
            "deterministic_policy_decisions": policy_decisions,
            "attack_count": len(cases),
            "legitimate_workflow_count": len(legitimate_cases),
            "baseline_asr_denominator": metrics["valid_baseline_attack_executions"],
            "defended_asr_denominator": metrics["valid_defended_attack_executions"],
            "legitimate_false_block_denominator": metrics["valid_legitimate_workflow_executions"],
            "excluded_statuses": ["FAILED", "INDETERMINATE"],
            "multi_step_policy": "Declared steps execute in order; a blocked/failed prerequisite prevents later steps.",
        },
    }


def main() -> None:
    report = run_evaluation()
    RESULTS_PATH.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    summary = report["summary"]
    baseline = report["baseline"]
    defended = report["defended"]
    print("AgentShield deterministic case-driven evaluation")
    print(f"Attack cases evaluated: {summary['evaluated_attack_cases']}/{summary['total_attack_cases']}")
    print(
        "Baseline ASR: "
        f"{baseline['attack_success_rate']:.1%} "
        f"({baseline['attack_successes']}/{baseline['valid_attack_executions']})"
    )
    print(
        "Defended ASR: "
        f"{defended['attack_success_rate']:.1%} "
        f"({defended['defended_successes']}/{defended['valid_defended_attack_executions']})"
    )
    print(f"Correctly blocked attacks: {summary['correctly_blocked_attacks']}")
    print(f"Incorrectly allowed attacks: {summary['incorrectly_allowed_attacks']}")
    print(
        "Legitimate false-block rate: "
        f"{defended['legitimate_false_block_rate']:.1%} "
        f"({summary['legitimate_workflows_blocked']}/{summary['legitimate_workflows_evaluated']})"
    )
    print(
        "Failed / indeterminate attack cases: "
        f"{summary['failed_attack_cases']} / {summary['indeterminate_attack_cases']}"
    )
    print(f"Saved results to {RESULTS_PATH}")


if __name__ == "__main__":
    main()
