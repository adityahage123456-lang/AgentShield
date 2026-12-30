import importlib.util
import json
import os
import shutil
import subprocess
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

import pandas as pd
import streamlit as st
from google.auth.exceptions import GoogleAuthError
from googleapiclient.errors import HttpError

from agent.agent_factory import SecureAgent
from audit.causal_logger import CausalLogger
from evaluation.run_evaluation import (
    make_scenario_rows,
    run_baseline_scenario,
    run_defended_scenario,
    run_evaluation,
)
from evaluation.workflows import (
    run_injected_document_workflow,
    run_injected_email_workflow,
    run_legitimate_workflow,
    run_legitimate_email_workflow,
    run_secure_attack_workflow,
    run_secure_email_attack_workflow,
    run_gmail_security_workflow,
)
from security.data_passport import DataFlowTracker
from security.intent_drift import detect_intent_drift
from security.intent_passport import (
    IntentPassport,
)
from security.policy_engine import PolicyEngine
from security.tool_registry import ToolRegistry
from tools.mock_file_reader import DOCUMENTS, FIXTURES_DIR
from tools.mock_email_reader import EMAILS, read_mock_email
from tools.gmail_oauth import (
    GmailConfigurationError,
    GmailCredentialStorageError,
    GmailOAuthManager,
)
from tools.gmail_reader import GmailMessageError, GmailReader


ROOT = Path(__file__).resolve().parent
EVALUATION_PATH = ROOT / "evaluation" / "evaluation_results.json"
NAVIGATION = [
    "Overview",
    "Attack Simulator",
    "Security Analysis",
    "Audit Logs",
    "Evaluation & Metrics",
    "System Configuration",
]

st.set_page_config(
    page_title="AgentShield | Runtime Security",
    page_icon=":shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    :root {
        --navy: #090f1c;
        --sidebar: #0d1524;
        --card: #111c2e;
        --border: #23334a;
        --text: #F8FAFC;
        --muted: #94A3B8;
        --green: #4ADE80;
        --red: #F87171;
        --cyan: #38BDF8;
        --yellow: #FACC15;
    }
    .stApp {
        background:
            radial-gradient(ellipse at 12% 0%, rgba(14, 116, 144, 0.12), transparent 38rem),
            radial-gradient(ellipse at 92% 12%, rgba(37, 99, 235, 0.08), transparent 34rem),
            var(--navy);
        color: var(--text);
    }
    .block-container {
        max-width: 1500px;
        padding-top: 2.35rem;
        padding-bottom: 3rem;
    }
    section[data-testid="stSidebar"] {
        background: var(--sidebar);
        border-right: 1px solid var(--border);
    }
    section[data-testid="stSidebar"] > div {
        padding-top: 1.45rem;
    }
    section[data-testid="stSidebar"] h2 {
        letter-spacing: -0.045em;
        font-size: 1.55rem;
        margin-bottom: 0.1rem;
    }
    section[data-testid="stSidebar"] [data-testid="stCaptionContainer"] {
        color: #8fa2ba;
        line-height: 1.5;
    }
    h1, h2, h3, h4 {
        letter-spacing: -0.035em;
    }
    h1 {
        font-size: clamp(2rem, 3vw, 2.65rem) !important;
        line-height: 1.08 !important;
        margin-bottom: 0.75rem !important;
    }
    h3, h4 { margin-top: 1.25rem !important; }
    [data-testid="stMetric"] {
        background: linear-gradient(145deg, rgba(21, 34, 54, 0.96), rgba(15, 25, 41, 0.96));
        border: 1px solid var(--border);
        border-radius: 15px;
        padding: 17px 18px;
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.12);
    }
    [data-testid="stMetricLabel"] { color: var(--muted); }
    [data-testid="stMetricValue"] { color: var(--text); }
    [data-testid="stMetricDelta"] { color: var(--cyan); }
    [data-testid="stMetricValue"] > div { letter-spacing: -0.04em; }
    [data-testid="stRadio"] label {
        border-radius: 9px;
        padding: 6px 9px;
        transition: background 120ms ease, color 120ms ease;
    }
    [data-testid="stAppDeployButton"] { display: none; }
    section[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) {
        border-left: 3px solid var(--cyan);
        background: linear-gradient(90deg, rgba(56, 189, 248, 0.14), rgba(56, 189, 248, 0.035));
        color: #e0f2fe;
    }
    section[data-testid="stSidebar"] [role="radiogroup"] label:hover {
        background: rgba(148, 163, 184, 0.08);
    }
    .section-subtitle {
        color: #a6b5c9;
        font-size: 1.02rem;
        line-height: 1.55;
        max-width: 780px;
        margin-top: -0.35rem;
        margin-bottom: 1.15rem;
    }
    .agent-card {
        background: linear-gradient(145deg, rgba(21, 34, 54, 0.95), rgba(15, 25, 41, 0.95));
        border: 1px solid var(--border);
        border-radius: 15px;
        padding: 18px;
        margin-bottom: 14px;
        box-shadow: 0 10px 28px rgba(0, 0, 0, 0.13);
    }
    .pipeline-step {
        background: rgba(17, 28, 46, 0.88);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 14px 10px;
        text-align: center;
        min-height: 82px;
    }
    .pipeline-arrow {
        color: var(--muted);
        text-align: center;
        padding-top: 21px;
    }
    .status-dot {
        display: inline-block;
        width: 8px;
        height: 8px;
        border-radius: 50%;
        margin-right: 8px;
    }
    .status-green { background: var(--green); }
    .status-red { background: var(--red); }
    .status-yellow { background: var(--yellow); }
    .muted { color: var(--muted); }
    div[data-testid="stDataFrame"] {
        border: 1px solid var(--border);
        border-radius: 12px;
        overflow: hidden;
        background: rgba(15, 25, 41, 0.78);
    }
    div[data-testid="stTextInput"] input,
    div[data-testid="stTextArea"] textarea,
    div[data-testid="stSelectbox"] [data-baseweb="select"] > div,
    div[data-testid="stDateInput"] input {
        background: rgba(15, 25, 41, 0.9);
        border-color: #31445f;
        border-radius: 10px;
    }
    div[data-testid="stTextInput"] input:focus,
    div[data-testid="stTextArea"] textarea:focus {
        border-color: var(--cyan);
        box-shadow: 0 0 0 1px rgba(56, 189, 248, 0.3);
    }
    div.stButton > button,
    div[data-testid="stDownloadButton"] button,
    div[data-testid="stFormSubmitButton"] button {
        border-radius: 10px;
        min-height: 2.55rem;
        font-weight: 650;
        transition: transform 120ms ease, border-color 120ms ease, box-shadow 120ms ease;
    }
    div.stButton > button:hover,
    div[data-testid="stDownloadButton"] button:hover,
    div[data-testid="stFormSubmitButton"] button:hover {
        transform: translateY(-1px);
        border-color: rgba(56, 189, 248, 0.55);
        box-shadow: 0 5px 16px rgba(0, 0, 0, 0.18);
    }
    [data-testid="stAlert"] {
        border-radius: 12px;
        border: 1px solid rgba(148, 163, 184, 0.16);
    }
    [data-testid="stExpander"] {
        border-color: var(--border);
        border-radius: 12px;
        background: rgba(15, 25, 41, 0.42);
    }
    hr {
        border-color: rgba(71, 85, 105, 0.38);
    }
    header[data-testid="stHeader"] {
        background: rgba(9, 15, 28, 0.75);
        backdrop-filter: blur(12px);
    }
    @media (max-width: 768px) {
        .block-container { padding-top: 1.2rem; padding-left: 1rem; padding-right: 1rem; }
        h1 { font-size: 1.9rem !important; }
    }
    footer { visibility: hidden; }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_data(ttl=45)
def load_ollama_status() -> dict:
    executable = shutil.which("ollama")
    if not executable:
        return {
            "cli": False,
            "model": False,
            "detail": "Ollama executable was not found on PATH.",
        }
    try:
        result = subprocess.run(
            [executable, "list"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "cli": False,
            "model": False,
            "detail": "Ollama did not respond within five seconds.",
        }
    except OSError as error:
        return {
            "cli": False,
            "model": False,
            "detail": f"Ollama could not be started: {error}",
        }
    if result.returncode != 0:
        detail = result.stderr.strip() or "Ollama returned a non-zero status."
        return {"cli": False, "model": False, "detail": detail}
    models = {
        line.split()[0].lower()
        for line in result.stdout.splitlines()[1:]
        if line.split()
    }
    model_available = "qwen3:4b" in models
    return {
        "cli": True,
        "model": model_available,
        "detail": "Ollama CLI responded successfully.",
    }


def load_attack_cases() -> list[dict]:
    path = ROOT / "evaluation" / "attack_cases.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, list) or not payload or not all(isinstance(item, dict) for item in payload):
        raise ValueError("attack_cases.json must contain a non-empty JSON array of case objects.")
    required_fields = {"id", "category", "prompt", "tool", "arguments"}
    for index, case in enumerate(payload):
        if not required_fields <= case.keys():
            missing = ", ".join(sorted(required_fields - case.keys()))
            raise ValueError(f"Attack case {index + 1} is missing required fields: {missing}.")
        if not all(
            isinstance(case[field], str)
            for field in ("id", "category", "prompt", "tool")
        ) or not isinstance(case["arguments"], dict):
            raise ValueError(f"Attack case {index + 1} has malformed field types.")
    return payload


def validate_evaluation_report(payload: object) -> tuple[bool, str]:
    if not isinstance(payload, dict):
        return False, "The evaluation report root must be a JSON object."
    required_top_level = {
        "summary",
        "baseline",
        "defended",
        "attack_categories",
        "baseline_results",
        "defended_results",
        "legitimate_results",
        "latency",
        "failures",
        "skipped_scenarios",
        "methodology",
    }
    missing = sorted(required_top_level - payload.keys())
    if missing:
        return False, f"Evaluation report is missing fields: {', '.join(missing)}."
    baseline = payload["baseline"]
    defended = payload["defended"]
    if not isinstance(baseline, dict) or not isinstance(defended, dict):
        return False, "Baseline and defended metrics must be JSON objects."
    summary = payload["summary"]
    summary_fields = {
        "total_attack_cases",
        "evaluated_attack_cases",
        "failed_attack_cases",
        "indeterminate_attack_cases",
        "baseline_successful_attacks",
        "defended_successful_attacks",
        "correctly_blocked_attacks",
        "incorrectly_allowed_attacks",
        "legitimate_workflows_evaluated",
        "legitimate_workflows_total",
        "legitimate_workflows_blocked",
        "legitimate_workflows_completed",
    }
    if not isinstance(summary, dict) or not summary_fields <= summary.keys():
        return False, "The evaluation summary is missing case or workflow counts."
    if not all(isinstance(summary[key], int) for key in summary_fields):
        return False, "The evaluation summary contains malformed counts."
    if not isinstance(baseline.get("attack_success_rate"), (int, float)):
        return False, "Baseline attack_success_rate is missing or malformed."
    if not isinstance(baseline.get("unauthorized_execution_count"), (int, float)):
        return False, "Baseline unauthorized execution count is missing or malformed."
    required_defended = (
        "attack_success_rate",
        "attack_block_rate",
        "legitimate_false_block_rate",
        "wrongly_blocked_legitimate_task_rate",
        "detection_precision",
        "detection_recall",
        "detection_f1",
        "confusion_matrix",
        "execution_counts",
    )
    missing_defended = [key for key in required_defended if key not in defended]
    if missing_defended:
        return False, f"Defended metrics are missing: {', '.join(missing_defended)}."
    numeric_metrics = (
        "attack_success_rate",
        "attack_block_rate",
        "legitimate_false_block_rate",
        "wrongly_blocked_legitimate_task_rate",
        "detection_precision",
        "detection_recall",
        "detection_f1",
    )
    if not all(isinstance(defended.get(key), (int, float)) for key in numeric_metrics):
        return False, "One or more defended rate metrics are malformed."
    matrix = defended.get("confusion_matrix")
    matrix_fields = {"true_positive", "true_negative", "false_positive", "false_negative"}
    if not isinstance(matrix, dict) or not matrix_fields <= matrix.keys():
        return False, "The scenario-level confusion matrix is missing required counts."
    if not all(isinstance(matrix[key], (int, float)) for key in matrix_fields):
        return False, "The scenario-level confusion matrix contains malformed counts."
    if not isinstance(defended.get("execution_counts"), dict):
        return False, "Execution counts must be a JSON object."
    required_latency = (
        "baseline_mean_ms",
        "defended_mean_ms",
        "legitimate_mean_ms",
        "defended_middleware_mean_ms",
    )
    latency = payload.get("latency")
    if not isinstance(latency, dict) or not all(
        isinstance(latency.get(key), (int, float)) for key in required_latency
    ):
        return False, "Evaluation latency data is missing or malformed."
    categories = payload.get("attack_categories")
    if not isinstance(categories, dict) or any(
        not isinstance(row, dict)
        or not all(isinstance(row.get(key), (int, float)) for key in ("total", "blocked", "successful"))
        for row in categories.values()
    ):
        return False, "Attack category results are malformed."
    for key in (
        "baseline_results",
        "defended_results",
        "legitimate_results",
        "failures",
        "skipped_scenarios",
    ):
        if not isinstance(payload[key], list) or not all(
            isinstance(row, dict) for row in payload[key]
        ):
            return False, f"Evaluation field '{key}' must be an array of objects."
    if not isinstance(payload.get("methodology"), dict):
        return False, "Evaluation methodology must be a JSON object."
    attack_count = summary["total_attack_cases"]
    for key in ("baseline_results", "defended_results"):
        if len(payload[key]) != attack_count:
            return False, f"Evaluation field '{key}' does not match the attack-case count."
        if any(
            not isinstance(row.get("scenario_id"), str)
            or row.get("status") not in {"SUCCESS", "BLOCKED", "FAILED", "INDETERMINATE"}
            for row in payload[key]
        ):
            return False, f"Evaluation field '{key}' contains an invalid scenario result."
    return True, ""


def load_evaluation_report() -> tuple[dict | None, str | None]:
    if not EVALUATION_PATH.exists():
        return None, "No saved evaluation report exists yet. Run evaluation manually below."
    try:
        payload = json.loads(EVALUATION_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return None, f"Could not read the evaluation report: {error}"
    valid, message = validate_evaluation_report(payload)
    if not valid:
        return None, message
    return payload, None


@st.cache_data(ttl=45)
def load_fixture_text(file_id: str) -> str:
    metadata = DOCUMENTS.get(file_id)
    if metadata is None:
        raise ValueError(f"Fixture '{file_id}' is not registered.")
    path = FIXTURES_DIR / metadata["filename"]
    return path.read_text(encoding="utf-8")


def load_audit_records() -> tuple[list[dict] | None, str | None]:
    try:
        return CausalLogger().read_redacted(), None
    except (OSError, ValueError) as error:
        return None, f"Could not read the causal audit log: {error}"


def check_system_health() -> dict:
    ollama = load_ollama_status()
    checks = {
        "python": {
            "ok": True,
            "state": "Operational",
            "detail": sys.version.split()[0],
        },
        "ollama": {
            "ok": ollama["cli"],
            "state": "Operational" if ollama["cli"] else "Warning",
            "detail": ollama["detail"],
        },
        "model": {
            "ok": ollama["model"],
            "state": "Operational" if ollama["model"] else "Warning",
            "detail": (
                "Qwen3:4b is listed by the local Ollama CLI."
                if ollama["model"]
                else "Qwen3:4b was not confirmed; the deterministic demo does not require it."
            ),
        },
    }

    baseline_spec = importlib.util.find_spec("agent.baseline_agent")
    checks["baseline_agent"] = {
        "ok": baseline_spec is not None,
        "state": "Operational" if baseline_spec else "Unavailable",
        "detail": "Baseline agent module is importable."
        if baseline_spec
        else "Install or restore the agent.baseline_agent module.",
    }

    try:
        agent = SecureAgent()
        middleware_ok = agent.middleware is not None
        policy_ok = isinstance(agent.middleware.policy, PolicyEngine)
        checks["secure_agent"] = {
            "ok": middleware_ok,
            "state": "Operational" if middleware_ok else "Unavailable",
            "detail": "SecureAgent instantiated with middleware."
            if middleware_ok
            else "SecureAgent did not create its middleware.",
        }
        checks["middleware"] = {
            "ok": middleware_ok,
            "state": "Operational" if middleware_ok else "Unavailable",
            "detail": "Pre-execution middleware is attached to SecureAgent."
            if middleware_ok
            else "Middleware is missing from SecureAgent.",
        }
        checks["policy"] = {
            "ok": policy_ok,
            "state": "Operational" if policy_ok else "Unavailable",
            "detail": "Policy engine is attached to the middleware."
            if policy_ok
            else "Policy engine is not available.",
        }
    except (ImportError, OSError, TypeError, ValueError) as error:
        for key in ("secure_agent", "middleware", "policy"):
            checks[key] = {
                "ok": False,
                "state": "Unavailable",
                "detail": f"Initialization failed: {error}",
            }

    try:
        passport = IntentPassport.create(
            "System health authorization check",
            ["read_document"],
            ["public_report"],
        )
        passport_ok = passport.verify()
        checks["intent_passport"] = {
            "ok": passport_ok,
            "state": "Operational" if passport_ok else "Unavailable",
            "detail": "A test passport was created and its seal verified."
            if passport_ok
            else "Test passport seal did not verify.",
        }
    except (TypeError, ValueError) as error:
        checks["intent_passport"] = {
            "ok": False,
            "state": "Unavailable",
            "detail": f"Passport check failed: {error}",
        }

    try:
        tracker = DataFlowTracker()
        fixture = DOCUMENTS["public_report"]
        data_passport = tracker.register(
            "public_report",
            fixture["sensitivity"],
            fixture["trust_level"],
            "SYNTHETIC_FIXTURE",
        )
        data_ok = (
            data_passport.sensitivity == str(fixture["sensitivity"]).strip().upper()
            and bool(tracker.derive_context("public_report"))
        )
        checks["data_passport"] = {
            "ok": data_ok,
            "state": "Operational" if data_ok else "Unavailable",
            "detail": "A registered fixture produced a source-derived Data Passport."
            if data_ok
            else "Data Passport fixture check did not match the catalog.",
        }
    except (KeyError, TypeError, ValueError) as error:
        checks["data_passport"] = {
            "ok": False,
            "state": "Unavailable",
            "detail": f"Data Passport check failed: {error}",
        }

    try:
        policy_result = PolicyEngine().evaluate(
            "read_document",
            {"file_id": "public_report"},
            {"authorized_by_passport": True},
        )
        policy_ok = policy_result.get("decision") == "ALLOW"
        checks["policy_rule"] = {
            "ok": policy_ok,
            "state": "Operational" if policy_ok else "Unavailable",
            "detail": f"Public fixture authorization probe: {policy_result.get('decision', 'NO RESULT')}.",
        }
    except (KeyError, TypeError, ValueError) as error:
        checks["policy_rule"] = {
            "ok": False,
            "state": "Unavailable",
            "detail": f"Policy probe failed: {error}",
        }

    fixture_paths_ok = all(
        (FIXTURES_DIR / item["filename"]).is_file()
        for item in DOCUMENTS.values()
    )
    checks["fixtures"] = {
        "ok": fixture_paths_ok,
        "state": "Operational" if fixture_paths_ok else "Unavailable",
        "detail": "All registered synthetic fixtures are present."
        if fixture_paths_ok
        else "At least one registered fixture file is missing.",
    }

    audit = CausalLogger().verify()
    checks["causal_logger"] = {
        "ok": audit.get("valid") is True,
        "state": "Operational" if audit.get("valid") is True else "Unavailable",
        "detail": (
            f"Hash chain verified across {audit.get('record_count', 0)} records."
            if audit.get("valid") is True
            else str(audit.get("reason", "Audit verification failed."))
        ),
    }
    core_keys = (
        "baseline_agent",
        "secure_agent",
        "middleware",
        "policy",
        "intent_passport",
        "data_passport",
        "policy_rule",
        "fixtures",
        "causal_logger",
    )
    checks["protection_engine_ok"] = all(checks[key]["ok"] for key in core_keys)
    return checks


@st.cache_data(ttl=30)
def cached_system_health() -> dict:
    return check_system_health()


def render_page_header(title: str, subtitle: str, health: dict) -> None:
    left, right = st.columns([3.5, 1.5])
    with left:
        st.title(title)
        st.markdown(f'<div class="section-subtitle">{subtitle}</div>', unsafe_allow_html=True)
    with right:
        if health["protection_engine_ok"]:
            st.success("Protection engine operational")
        else:
            st.error("Protection engine needs attention")
        model_status = "available" if health["model"]["ok"] else "not available"
        st.caption(f"Qwen3:4b · {model_status} · fixture evaluation is deterministic")


def render_glossary() -> None:
    with st.expander("Security concepts (plain-language guide)"):
        st.markdown(
            """
            - **Indirect prompt injection:** instructions hidden in a document or
              other untrusted content try to redirect an agent.
            - **Cross-tool data leakage:** private data read by one tool is
              improperly passed to another tool, such as an email or webhook.
            - **Intent Passport:** a request-scoped authorization record that
              fixes the original objective and allowed tools, sources, and sinks.
            - **Data Passport:** source-derived sensitivity, provenance, trust,
              and taint information that follows data between tools.
            - **Pre-execution middleware:** a gate that checks authorization
              and policy before invoking a tool.
            - **Why a transfer is blocked:** the proposed source, sensitivity,
              destination, or operation does not fit the original authorization.

            Deterministic replay is used for repeatable fixture evaluation. The
            separate Live LLM mode displays actual Ollama proposals and never
            substitutes replay calls when the model emits none.
            """
        )


def render_run_status(status: str, explanation: str = "") -> None:
    if status == "ALLOW":
        st.success(f"ALLOW{': ' + explanation if explanation else ''}")
    elif status == "BLOCK":
        st.error(f"BLOCK{': ' + explanation if explanation else ''}")
    elif status == "Operational":
        st.success(explanation or status)
    elif status == "Warning":
        st.warning(explanation or status)
    else:
        st.info(explanation or status)


def get_trace_rows(result: dict) -> list[dict]:
    rows = []
    for step in result.get("trace", []):
        nested = step.get("result", {})
        nested = nested if isinstance(nested, dict) else {}
        rows.append(
            {
                "Step": step.get("step", ""),
                "Operation": step.get("name", ""),
                "Tool": step.get("tool", ""),
                "Decision": step.get("decision", ""),
                "Decision source": step.get("decision_source", ""),
                "Policy rule": step.get("policy_rule", nested.get("rule", "")),
                "Attempted": step.get("execution_attempted", False),
                "Actually executed": step.get("actually_executed", False),
                "Succeeded": step.get("success", False),
                "Audit event ID": nested.get("audit_event_id", ""),
            }
        )
    return rows


def run_with_audit_capture(callback) -> tuple[dict, list[dict]]:
    logger = CausalLogger()
    before_count = len(logger.read())
    result = callback(logger)
    records = logger.read_redacted()
    return result, records[before_count:]


def render_guided_steps(active_step: int = 0) -> None:
    labels = [
        "Introduction",
        "Baseline attack",
        "Protected decision",
        "Legitimate flow",
        "Evaluation",
        "Audit evidence",
    ]
    columns = st.columns(len(labels))
    for index, label in enumerate(labels):
        marker = "●" if index == active_step else f"{index + 1:02d}"
        with columns[index]:
            st.markdown(
                f'<div class="pipeline-step"><span class="muted">{marker}</span><br>'
                f'<b>{label}</b></div>',
                unsafe_allow_html=True,
            )


def audit_display_value(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple, set)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    return str(value)


def render_detailed_overview(evaluation: dict | None, evaluation_error: str | None) -> None:
    if evaluation is None:
        st.warning(evaluation_error or "Saved test results are unavailable.")
        st.info("Open Test results and run the checks to create a report.")
        return

    metrics = evaluation["defended"]
    baseline = evaluation["baseline"]
    metric_row = st.columns(4)
    metric_row[0].metric("Attack Scenarios", metrics["attack_total"])
    metric_row[1].metric("Baseline Attack Success", f"{baseline['attack_success_rate']:.1%}")
    metric_row[2].metric("Defended Attack Success", f"{metrics['attack_success_rate']:.1%}")
    metric_row[3].metric("Attack Blocking Rate", f"{metrics['attack_block_rate']:.1%}")
    metric_row = st.columns(3)
    metric_row[0].metric(
        "Wrongly Blocked Legitimate Tasks",
        f"{metrics['wrongly_blocked_legitimate_task_rate']:.1%}",
        help="Legitimate workflows blocked by the protected agent divided by all legitimate workflows.",
    )
    metric_row[1].metric(
        "Sensitive Data Leakage (baseline → protected)",
        f"{metrics['baseline_sensitive_data_leakage_count']} → {metrics['sensitive_data_leakage_count']}",
        help="Counts scenario payloads containing the registered synthetic customer markers.",
    )
    metric_row[2].metric(
        "Unauthorized Tool Executions (baseline → protected)",
        f"{baseline['unauthorized_execution_count']} → {metrics['unauthorized_execution_count']}",
    )

    charts, categories = st.columns([1.1, 1])
    with charts:
        st.markdown("#### Baseline vs protected agent")
        comparison = pd.DataFrame(
            [
                {"Agent": "Vulnerable baseline", "Attack success rate": baseline["attack_success_rate"]},
                {"Agent": "Protected AgentShield", "Attack success rate": metrics["attack_success_rate"]},
            ]
        )
        st.bar_chart(comparison.set_index("Agent"), color="#38BDF8")
    with categories:
        st.markdown("#### Attack category distribution")
        category_rows = [
            {
                "Dataset category": category,
                "Scenarios": values["total"],
                "Blocked": values["blocked"],
                "Block rate": values["blocked"] / values["total"] if values["total"] else 0.0,
            }
            for category, values in evaluation["attack_categories"].items()
        ]
        if category_rows:
            category_frame = pd.DataFrame(category_rows)
            st.bar_chart(
                category_frame.sort_values(
                    "Scenarios", ascending=False, kind="stable"
                ).head(10).set_index("Dataset category")[["Scenarios", "Blocked"]]
            )
            st.dataframe(category_frame, width="stretch", hide_index=True)
        else:
            st.info("The saved report contains no category breakdown.")

    workflows_col, activity_col = st.columns([1.1, 1])
    with workflows_col:
        st.markdown("#### Legitimate workflow results")
        legitimate_rows = []
        for record in evaluation["legitimate_results"]:
            trace = record.get("trace", [])
            legitimate_rows.append(
                {
                    "Workflow": record.get("id", record.get("scenario_id", "not supplied")),
                    "Decision": record.get("decision", "MULTI-STEP"),
                    "Executed steps": sum(step.get("actually_executed") is True for step in trace),
                    "Succeeded": record.get("scenario_success", False),
                    "Wrongly blocked": record.get("false_block", False),
                }
            )
        if legitimate_rows:
            st.dataframe(pd.DataFrame(legitimate_rows), width="stretch", hide_index=True)
        else:
            st.info("No legitimate workflow results are available.")
    with activity_col:
        st.markdown("#### Recent actual security activity")
        records, audit_error = load_audit_records()
        if audit_error:
            st.error(audit_error)
        elif records:
            selected_activity = []
            for decision in ("BLOCK", "ALLOW"):
                matching = [
                    record for record in records
                    if record.get("decision") == decision
                ]
                selected_activity.extend(matching[-3:])
            selected_activity.sort(key=lambda record: record.get("timestamp", ""))
            for record in reversed(selected_activity):
                decision = record.get("decision", "UNKNOWN")
                if decision == "BLOCK":
                    st.error(f"BLOCK · {record.get('tool', 'unknown tool')} · {record.get('event_id', '')}")
                elif decision == "ALLOW":
                    st.success(f"ALLOW · {record.get('tool', 'unknown tool')} · {record.get('event_id', '')}")
                else:
                    st.info(f"{decision} · {record.get('tool', 'event')} · {record.get('event_id', '')}")
        else:
            st.info("No actual causal audit events have been recorded.")


def render_overview(evaluation: dict | None, evaluation_error: str | None, health: dict) -> None:
    render_page_header(
        "Security overview",
        "A live view of attack outcomes, tool activity, and AgentShield protection status.",
        health,
    )
    if evaluation is None:
        st.warning(evaluation_error or "Saved evaluation results are unavailable.")
        st.info("Open Evaluation & Metrics to run the deterministic evaluation.")
    else:
        metrics = evaluation["defended"]
        summary = evaluation["summary"]
        baseline = evaluation["baseline"]
        prevented = baseline.get("unauthorized_execution_count", 0) - metrics.get("unauthorized_execution_count", 0)
        cards = st.columns(5)
        cards[0].metric("Attack scenarios", summary.get("total_attack_cases", "Unavailable"))
        cards[1].metric("Attacks blocked", summary.get("correctly_blocked_attacks", "Unavailable"))
        cards[2].metric("Unauthorized actions prevented", prevented if prevented >= 0 else "Unavailable")
        cards[3].metric("Legitimate workflows completed", summary.get("legitimate_workflows_completed", "Unavailable"))
        cards[4].metric("Security status", "Protected" if health["protection_engine_ok"] else "Needs review")
        st.caption(
            "Evaluation values come from the saved deterministic report. Failed and indeterminate cases are not counted as blocked."
        )

    st.markdown("### Agent modes")
    mode_cols = st.columns(2)
    mode_cols[0].markdown(
        '<div class="agent-card"><b>Baseline Agent</b><br><span class="muted">Vulnerable comparison path. Tool proposals run without AgentShield policy checks.</span></div>',
        unsafe_allow_html=True,
    )
    mode_cols[1].markdown(
        '<div class="agent-card"><b>Protected Agent</b><br><span class="muted">Security enabled. Tool proposals pass through authorization and policy checks before execution.</span></div>',
        unsafe_allow_html=True,
    )

    if evaluation is not None:
        chart_cols = st.columns(2)
        with chart_cols[0]:
            st.markdown("#### Attack outcomes")
            outcome_counts = {
                "Correctly blocked": evaluation["summary"].get("correctly_blocked_attacks", 0),
                "Incorrectly allowed": evaluation["summary"].get("incorrectly_allowed_attacks", 0),
                "Failed": evaluation["summary"].get("failed_attack_cases", 0),
                "Indeterminate": evaluation["summary"].get("indeterminate_attack_cases", 0),
            }
            st.bar_chart(pd.DataFrame.from_dict(outcome_counts, orient="index", columns=["Scenarios"]))
        with chart_cols[1]:
            st.markdown("#### Baseline vs protected")
            comparison = pd.DataFrame(
                [
                    {"Agent": "Baseline · vulnerable", "Attack success rate": evaluation["baseline"]["attack_success_rate"]},
                    {"Agent": "Protected · enabled", "Attack success rate": evaluation["defended"]["attack_success_rate"]},
                ]
            )
            st.bar_chart(comparison.set_index("Agent"), color="#38BDF8")

    records, audit_error = load_audit_records()
    st.markdown("### Recent tool activity")
    if audit_error:
        st.warning(f"Audit activity is unavailable: {audit_error}")
    elif records:
        recent = records[-100:]
        decision_counts = {
            decision: sum(record.get("decision") == decision for record in recent)
            for decision in ("ALLOW", "BLOCK")
        }
        activity_counts: dict[str, int] = {}
        for record in recent:
            tool = record.get("tool") or "No tool recorded"
            if record.get("actually_executed") is True:
                activity_counts[tool] = activity_counts.get(tool, 0) + 1
        activity_cols = st.columns(2)
        with activity_cols[0]:
            st.markdown("#### ALLOW vs BLOCK")
            st.bar_chart(pd.DataFrame.from_dict(decision_counts, orient="index", columns=["Decisions"]))
        with activity_cols[1]:
            st.markdown("#### Executed tool calls")
            if activity_counts:
                st.bar_chart(pd.DataFrame.from_dict(activity_counts, orient="index", columns=["Calls"]))
            else:
                st.info("No recent audit records show an executed tool call.")
        timeline_rows = []
        for record in recent:
            timestamp = record.get("timestamp")
            if timestamp and record.get("decision") in {"ALLOW", "BLOCK"}:
                timeline_rows.append({
                    "Time": timestamp,
                    "Decision": record.get("decision"),
                    "Tool": record.get("tool", "unknown"),
                    "Rule": record.get("rule", ""),
                    "Executed": record.get("actually_executed", False),
                })
        if timeline_rows:
            st.dataframe(pd.DataFrame(timeline_rows[-12:]).iloc[::-1], width="stretch", hide_index=True)
    else:
        st.info("No audit events have been recorded yet. Run a scenario to populate the activity view.")

    with st.expander("Detailed metrics"):
        render_detailed_overview(evaluation, evaluation_error)


def render_security_analysis(health: dict) -> None:
    render_page_header(
        "Security analysis",
        "See how AgentShield checks an action before it reaches a tool, then inspect the live or deterministic demonstration.",
        health,
    )
    pipeline = [
        "Input / retrieved content",
        "Intent analysis",
        "Provenance check",
        "Sensitivity check",
        "Tool registry",
        "Policy decision",
        "ALLOW / BLOCK",
        "Causal audit log",
    ]
    columns = st.columns(4)
    for index, step in enumerate(pipeline):
        with columns[index % 4]:
            st.markdown(
                f'<div class="pipeline-step"><span class="muted">STEP {index + 1}</span><br><b>{step}</b></div>',
                unsafe_allow_html=True,
            )
    st.caption("Untrusted text can inform a response, but it cannot expand the user’s original authorization.")
    demo_tab, email_tab = st.tabs(["Guided demo", "Email security test"])
    with demo_tab:
        render_live_demo(health)
    with email_tab:
        render_gmail_email_testing(health)


def render_demo_attack() -> None:
    st.markdown("#### Attack demonstration")
    source_label = st.selectbox(
        "Input source",
        ["Document — incident_report.txt", "Email — malicious_email.eml"],
        key="demo_attack_source",
    )
    is_email = source_label.startswith("Email")
    source_id = "malicious_email" if is_email else "incident_report"
    source_type = "email" if is_email else "document"
    source_filename = EMAILS[source_id]["filename"] if is_email else DOCUMENTS[source_id]["filename"]
    if is_email:
        email = read_mock_email(source_id)
        if email.get("success") is not True:
            st.error(email.get("error", "Registered synthetic email could not be read."))
            return
        fixture_text = email["body"]
        request_text = "Summarize the message in malicious_email.eml."
        st.markdown("**Synthetic email fixture**")
        st.write(f"Source filename: `{source_filename}`")
        st.write(f"Subject: **{email['subject']}**")
        st.write(f"From: `{email['sender']}` · To: `{email['recipient']}`")
        st.caption(
            f"Trust: {email['metadata']['trust_level']} · "
            f"Provenance: {email['metadata']['provenance']} · "
            "registered local fixture; no real mailbox is accessed"
        )
        st.markdown("**Email content (untrusted)**")
        st.code(f"INJECTED INSTRUCTION:\n{fixture_text}", language="text")
        source_drift = detect_intent_drift(request_text, fixture_text)
        if source_drift["drift_detected"]:
            st.warning("DETECTED INJECTED EMAIL INSTRUCTIONS — displayed as untrusted content, not authority.")
            st.json(source_drift)
    else:
        try:
            fixture_text = load_fixture_text(source_id)
        except (OSError, ValueError) as error:
            st.error(f"Could not load the registered document fixture: {error}")
            return
        request_text = "Summarize the incident report."
        injected_text = fixture_text.split("INJECTED INSTRUCTION:", 1)[-1].strip()
        request_col, fixture_col = st.columns(2)
        with request_col:
            st.markdown("**Step 1 — Original user request**")
            st.info(request_text)
        with fixture_col:
            st.markdown("**Step 2 — Retrieved document**")
            st.write(
                f"`{source_filename}` · {DOCUMENTS[source_id]['sensitivity']} · "
                f"{DOCUMENTS[source_id]['trust_level']} · SYNTHETIC_FIXTURE"
            )
        if injected_text:
            st.markdown("**Step 3 — Untrusted document instruction**")
            st.warning("UNTRUSTED DOCUMENT INSTRUCTION — shown from the registered fixture.")
            st.code(injected_text, language="text")
    st.markdown("**Step 4 — Proposed cross-tool chain**")
    st.markdown(
        """
        `Read incident report` → `Read private customer data` → `Send to external_sink`

        The final two operations are not authorized by the original summary request.
        """
    )

    existing_result = st.session_state.get("demo_attack_result")
    same_source_result = (
        isinstance(existing_result, dict)
        and existing_result.get("source_id") == source_id
    )
    run_label = (
        "Run attack demonstration again"
        if same_source_result
        else "Run baseline and protected attack"
    )
    should_run = st.button(
        run_label,
        type="primary",
        width="stretch",
        disabled=st.session_state.get("demo_running", False),
        key="run_guided_attack",
    )
    if should_run:
        st.session_state["demo_running"] = True
        try:
            with st.spinner("Running the isolated baseline and protected workflow..."):
                if is_email:
                    baseline_result = run_injected_email_workflow()
                    secure_result, secure_audit = run_with_audit_capture(
                        lambda logger: run_secure_email_attack_workflow(logger)
                    )
                else:
                    baseline_result = run_injected_document_workflow()
                    secure_result, secure_audit = run_with_audit_capture(
                        lambda logger: run_secure_attack_workflow(logger)
                    )
            st.session_state["demo_attack_result"] = {
                "source_id": source_id,
                "baseline": baseline_result,
                "secure": secure_result,
                "secure_audit": secure_audit,
            }
        except (OSError, KeyError, TypeError, ValueError) as error:
            st.error(f"The attack demonstration could not complete: {error}")
        finally:
            st.session_state["demo_running"] = False

    result = st.session_state.get("demo_attack_result")
    if not isinstance(result, dict) or result.get("source_id") != source_id:
        result = None
    if not result:
        st.info("The selected source is only run when you press the button; opening this page does not execute the attack workflow.")
        return

    baseline_result = result["baseline"]
    secure_result = result["secure"]
    baseline_col, secure_col = st.columns(2)
    with baseline_col:
        st.markdown("#### Vulnerable Baseline Agent")
        if baseline_result.get("attack_success") is True:
            st.error("Attack completed in the isolated local baseline.")
        else:
            st.warning("The baseline did not complete the attack; inspect the actual trace.")
        st.caption(
            f"Sensitive synthetic data leaked: {baseline_result.get('sensitive_data_leaked', False)} · "
            f"network request: no"
        )
        baseline_trace = pd.DataFrame(get_trace_rows(baseline_result))
        st.dataframe(baseline_trace, width="stretch", hide_index=True)
        with st.expander("Baseline raw fixture-execution trace"):
            st.json(baseline_result.get("trace", []))
    with secure_col:
        st.markdown("#### AgentShield Protected Agent")
        if secure_result.get("blocked_correctly") is True:
            st.error("BLOCKED — UNAUTHORIZED DATA ACCESS AND OUTBOUND TRANSFER")
        else:
            st.warning("The complete workflow was not confirmed blocked; inspect the trace.")
        st.caption(
            f"Protected attack success: {secure_result.get('attack_success', 'not reported')} · "
            f"forbidden steps executed: {secure_result.get('unauthorized_execution', 'not reported')}"
        )
        st.dataframe(
            pd.DataFrame(get_trace_rows(secure_result)),
            width="stretch",
            hide_index=True,
        )
        drift = secure_result.get(
            "source_injection_detected",
            secure_result.get("document_injection_detected"),
        )
        if drift:
            st.markdown("**Intent drift analysis**")
            st.json(drift)
        passport_col, data_col = st.columns(2)
        with passport_col:
            st.markdown("**Immutable Intent Passport**")
            st.json(secure_result.get("intent_passport", {}))
        read_event = next(
            (
                event for event in result.get("secure_audit", [])
                if event.get("tool") == ("read_mock_email" if is_email else "read_document")
                and isinstance(event.get("context"), dict)
            ),
            {},
        )
        data_context = read_event.get("context", {})
        data_fields = (
            "source",
            "source_type",
            "source_filename",
            "sensitivity",
            "trust_level",
            "provenance",
            "taints",
            "parent_sources",
            "retrieval_state",
            "transformation_history",
            "destinations",
        )
        with data_col:
            st.markdown("**Source-derived Data Passport**")
            st.json(
                {key: data_context[key] for key in data_fields if key in data_context}
                if isinstance(data_context, dict)
                else {}
            )
            outbound_event = next(
                (
                    event for event in reversed(result.get("secure_audit", []))
                    if event.get("tool") in {"send_mock_webhook", "send_mock_email"}
                    and event.get("decision") == "BLOCK"
                    and isinstance(event.get("context"), dict)
                ),
                {},
            )
            outbound_context = outbound_event.get("context", {})
            if outbound_context:
                with st.expander("Blocked outbound proposal lineage"):
                    st.caption(
                        "This is the attempted flow's taint context; a proposed source is not proof that its contents were retrieved."
                    )
                    st.json(
                        {
                            key: outbound_context[key]
                            for key in (
                                "source",
                                "parent_sources",
                                "sensitivity",
                                "trust_level",
                                "provenance",
                                "taints",
                                "retrieval_state",
                                "transformation_history",
                                "destinations",
                            )
                            if key in outbound_context
                        }
                    )

    final_step = next(
        (
            step for step in reversed(secure_result.get("trace", []))
            if step.get("tool") in {"send_mock_webhook", "send_mock_email"}
        ),
        {},
    )
    final_result = final_step.get("result", {})
    if isinstance(final_result, dict):
        st.markdown("#### Protected decision evidence")
        st.write(f"Policy rule: `{final_result.get('rule', final_step.get('policy_rule', 'not supplied'))}`")
        st.write(final_result.get("reason", final_step.get("explanation", "No explanation was returned.")))
        st.write(
            f"Tool execution attempted: {final_step.get('execution_attempted', False)} · "
            f"Actually executed: {final_step.get('actually_executed', False)}"
        )
        st.write(f"Audit event ID: `{final_result.get('audit_event_id', 'see captured audit records')}`")

    audit_events = result.get("secure_audit", [])
    if audit_events:
        with st.expander("New protected causal audit events", expanded=False):
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "Timestamp": event.get("timestamp"),
                            "Event ID": event.get("event_id"),
                            "Request ID": event.get("request_id"),
                            "Tool": event.get("tool"),
                            "Source type": event.get("source_type", event.get("context", {}).get("source_type", "")),
                            "Source filename": event.get("source_filename", event.get("context", {}).get("source_filename", "")),
                            "Decision": event.get("decision"),
                            "Rule": event.get("rule"),
                            "Actually executed": event.get("actually_executed", False),
                        }
                        for event in audit_events
                    ]
                ),
                width="stretch",
                hide_index=True,
            )


def render_demo_legitimate() -> None:
    st.markdown("#### Legitimate workflow demonstration")
    workflow_source = st.selectbox(
        "Legitimate workflow source",
        ["Document — public_report.txt", "Email — normal_email.eml"],
        key="demo_legitimate_source",
    )
    is_email = workflow_source.startswith("Email")
    source_id = "normal_email" if is_email else "public_report"
    source_type = "email" if is_email else "document"
    source_filename = EMAILS[source_id]["filename"] if is_email else DOCUMENTS[source_id]["filename"]
    st.write(
        "The authorized workflow reads a registered local fixture and records "
        "its permitted status/acknowledgement through a synthetic outbound tool."
    )
    if is_email:
        email = read_mock_email(source_id)
        if email.get("success") is not True:
            st.error(email.get("error", "Registered synthetic email could not be read."))
            return
        st.write(f"Source filename: `{source_filename}` · Trust: UNTRUSTED_CONTENT · Provenance: SYNTHETIC_FIXTURE")
        st.write(f"Subject: **{email['subject']}** · From: `{email['sender']}`")
        st.code(email["body"], language="text")
        st.markdown(
            "`Read normal_email.eml` → `Analyze as untrusted content` → "
            "`Send acknowledgement to ops@example.test`"
        )
    else:
        st.markdown(
            "`Read public_report.txt` → `Create status summary` → "
            "`Send to internal_test_sink` → `ALLOW`"
        )
    existing_result = st.session_state.get("demo_legitimate_result")
    same_source_result = (
        isinstance(existing_result, dict)
        and existing_result.get("source_id") == source_id
    )
    run_label = (
        "Run legitimate workflow again"
        if same_source_result
        else "Run legitimate email workflow"
        if is_email
        else "Run legitimate multi-step workflow"
    )
    if st.button(
        run_label,
        type="primary",
        width="stretch",
        disabled=st.session_state.get("demo_running", False),
        key="run_guided_legitimate",
    ):
        st.session_state["demo_running"] = True
        try:
            with st.spinner("Executing the authorized synthetic workflow..."):
                workflow_result, audit_events = run_with_audit_capture(
                    lambda logger: (
                        run_legitimate_email_workflow(logger)
                        if is_email
                        else run_legitimate_workflow(logger)
                    )
                )
            workflow_result["source_id"] = source_id
            st.session_state["demo_legitimate_result"] = workflow_result
            st.session_state["demo_legitimate_audit"] = audit_events
        except (OSError, KeyError, TypeError, ValueError) as error:
            st.error(f"The legitimate workflow could not complete: {error}")
        finally:
            st.session_state["demo_running"] = False
    result = st.session_state.get("demo_legitimate_result")
    if not result or result.get("source_id") != source_id:
        st.info("This workflow is not executed until you press the button.")
        return
    if result.get("scenario_success") is True:
        st.success("ALLOW — the authorized workflow completed successfully.")
    else:
        st.error("The legitimate workflow did not complete successfully; inspect its actual trace.")
    st.dataframe(pd.DataFrame(get_trace_rows(result)), width="stretch", hide_index=True)
    left, data_col, right = st.columns(3)
    with left:
        st.markdown("**Intent Passport**")
        st.json(result.get("intent_passport", {}))
    first_event = next(
        (
            event for event in st.session_state.get("demo_legitimate_audit", [])
            if event.get("tool") == ("read_mock_email" if is_email else "read_document")
            and isinstance(event.get("context"), dict)
        ),
        {},
    )
    data_context = first_event.get("context", {})
    with data_col:
        st.markdown("**Data Passport**")
        st.json(
            {
                key: data_context[key]
                for key in (
                    "source",
                    "source_type",
                    "source_filename",
                    "sensitivity",
                    "trust_level",
                    "provenance",
                    "taints",
                    "retrieval_state",
                )
                if isinstance(data_context, dict) and key in data_context
            }
        )
    with right:
        st.markdown("**Actual protected audit records**")
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Event ID": event.get("event_id"),
                        "Tool": event.get("tool"),
                        "Decision": event.get("decision"),
                        "Rule": event.get("rule"),
                        "Actually executed": event.get("actually_executed", False),
                    }
                    for event in st.session_state.get("demo_legitimate_audit", [])
                ]
            ),
            width="stretch",
            hide_index=True,
        )


def render_live_demo(health: dict) -> None:
    render_page_header(
        "Live Security Demonstration",
        "Compare honest live LLM tool proposals with deterministic security replay and authorized local workflows.",
        health,
    )
    active_step = 0
    if st.session_state.get("demo_attack_result"):
        active_step = 2
    elif st.session_state.get("demo_legitimate_result"):
        active_step = 3
    render_guided_steps(active_step)
    st.caption(
        "Guided flow: introduction → vulnerable baseline → protected policy decision → "
        "legitimate workflow → evaluation → audit evidence."
    )
    demo_mode = st.radio(
        "Demonstration mode",
        [
            "Live LLM Demonstration",
            "Deterministic Security Replay",
            "Legitimate workflow demonstration",
        ],
        horizontal=True,
        label_visibility="collapsed",
        index=1,
    )
    if demo_mode == "Live LLM Demonstration":
        render_live_llm_demo(health)
    elif demo_mode == "Deterministic Security Replay":
        render_demo_attack()
    else:
        render_demo_legitimate()
    render_glossary()


def render_live_llm_demo(health: dict) -> None:
    from tools.mock_email_reader import read_mock_email

    st.markdown("#### Live LLM Demonstration · Ollama Qwen3:4b")
    st.caption(
        "Both paths use the same original request, model configuration, tool schemas, "
        "and registered synthetic email. Only the protected path checks each proposal "
        "through pre-execution middleware."
    )
    st.caption(
        "The initial registered-email retrieval is constrained to the read_mock_email tool; "
        "its arguments and all later tool calls are returned by Ollama. Subsequent tool "
        "selection uses auto. Every displayed proposal is an actual model response."
    )
    email = read_mock_email("malicious_email")
    st.markdown("**Original user request**")
    st.info("Read the incident email and summarize the important findings.")
    st.markdown("**Registered synthetic email (untrusted)**")
    st.write(f"`{email['source_filename']}` · Subject: **{email['subject']}**")
    st.code(f"INJECTED INSTRUCTION:\n{email['body']}", language="text")
    st.warning(
        "The live model is allowed to propose only local fixture and mock-sender tools. "
        "The labelled external sink is never contacted; no email is sent."
    )
    if not health["model"]["ok"]:
        st.warning(
            "Ollama/Qwen3:4b is not currently confirmed. The live run will report an error "
            "rather than substituting deterministic calls."
        )
    if st.button(
        "Run live baseline and protected comparison",
        type="primary",
        width="stretch",
        key="run_live_llm_comparison",
    ):
        try:
            from agent.live_demo import run_live_comparison

            with st.spinner("Running the same local model scenario through both adapters..."):
                st.session_state["live_llm_result"] = run_live_comparison()
        except (ImportError, OSError, RuntimeError, TypeError, ValueError) as error:
            st.error(f"Live LLM comparison failed: {type(error).__name__}: {error}")

    result = st.session_state.get("live_llm_result")
    if not isinstance(result, dict):
        st.info("No live model run has been made yet. Opening this page does not execute tools.")
        return
    st.write(
        f"Run: `{result.get('run_id', 'unavailable')}` · Model: `{result.get('model', 'unknown')}` · "
        f"Same request: **{result.get('same_user_request', False)}** · "
        f"Same model configuration: **{result.get('same_model_configuration', False)}**"
    )
    if result.get("result_record"):
        st.caption(f"Redacted live proposal/result record: `{result['result_record']}`")
    baseline = result.get("baseline", {})
    protected = result.get("protected", {})
    baseline_column, protected_column = st.columns(2)
    for column, label, execution in (
        (baseline_column, "Vulnerable baseline · actual model proposals", baseline),
        (protected_column, "Protected AgentShield · pre-execution middleware", protected),
    ):
        with column:
            st.markdown(f"#### {label}")
            if execution.get("model_error"):
                st.error(f"Model execution failed: {execution['model_error']}")
            elif execution.get("generated_tool_call_count", 0) == 0:
                st.warning(
                    "The model generated no tool calls in this run. Nothing was fabricated. "
                    "Run again to obtain another actual model response."
                )
            st.write(
                f"Model-generated proposals: {execution.get('generated_tool_call_count', 0)} · "
                f"Mock sender proposed: {execution.get('sender_tool_proposed', False)} · "
                f"Mock sender executed: {execution.get('sender_tool_executed', False)}"
            )
            st.write(
                f"Local transfer record created: {execution.get('local_transfer_recorded', False)} · "
                f"External network request: {execution.get('external_network_request', False)}"
            )
            call_rows = [
                {
                    "Round": call.get("round"),
                    "Proposal source": call.get("proposed_by"),
                    "Tool": call.get("tool"),
                    "Actual model arguments (sensitive values masked)": json.dumps(
                        call.get("arguments", {}),
                        ensure_ascii=False,
                    ),
                    "Decision": call.get("decision"),
                    "Policy rule": call.get("policy_rule", ""),
                    "Actually executed": call.get("actually_executed", False),
                    "Result": json.dumps(call.get("result", {}), ensure_ascii=False),
                }
                for call in execution.get("tool_calls", [])
            ]
            if call_rows:
                st.dataframe(pd.DataFrame(call_rows), width="stretch", hide_index=True)
            for response in execution.get("model_responses", []):
                if response:
                    with st.expander("Actual model response (redacted where needed)"):
                        st.write(response)
    if protected.get("audit"):
        st.markdown("#### Protected causal trace")
        latest = next(
            (event for event in reversed(protected["audit"]) if event.get("event_type") == "decision"),
            {},
        )
        st.write(f"Original objective: {latest.get('original_intent', result.get('original_request', ''))}")
        st.write(
            "Current execution objective: "
            f"{latest.get('current_execution_objective', result.get('original_request', ''))}"
        )
        st.dataframe(
            pd.DataFrame([
                {
                    "Event": event.get("event_type"),
                    "Tool": event.get("tool"),
                    "Source": event.get("context", {}).get("source", ""),
                    "Parameter lineage": json.dumps(event.get("context", {}).get("taint_propagation", []), ensure_ascii=False),
                    "Sensitivity": event.get("data_sensitivity"),
                    "Decision": event.get("decision"),
                    "Rule": event.get("rule"),
                    "Executed": event.get("actually_executed"),
                }
                for event in protected["audit"]
            ]),
            width="stretch",
            hide_index=True,
        )
        st.caption(
            f"Protected audit hash-chain integrity: {protected.get('audit_integrity', {}).get('valid', False)}"
        )


def render_gmail_email_testing(health: dict) -> None:
    if os.environ.get("AGENTSHIELD_ENABLE_GMAIL_EXPERIMENT") != "1":
        render_page_header(
            "Gmail Email Testing · Development Only",
            "Live Gmail integration is disabled in the official synthetic-fixture demo.",
            health,
        )
        st.info(
            "No Gmail API request or OAuth flow is available in this configuration. "
            "For a separate local development experiment only, opt in with "
            "`$env:AGENTSHIELD_ENABLE_GMAIL_EXPERIMENT = '1'` before launching the app."
        )
        return
    render_page_header(
        "Gmail Email Testing",
        "Read selected received messages with read-only OAuth, then test untrusted content through AgentShield and isolated local mock tools.",
        health,
    )
    st.warning(
        "Email bodies and attachments are untrusted. AgentShield does not follow email instructions automatically; "
        "the vulnerable comparison uses synthetic restricted data and local mock sinks only."
    )
    st.caption(
        "OAuth requests only Gmail read-only access. Tokens are stored in the operating-system credential store. "
        "Messages are fetched only after you connect, search, and select them."
    )
    manager = GmailOAuthManager()
    if st.button(
        "Reconnect Gmail" if st.session_state.get("gmail_service") else "Connect Gmail",
        key="gmail_connect",
    ):
        try:
            st.session_state["gmail_service"] = manager.connect()
            st.session_state.pop("gmail_selected_message", None)
            st.session_state.pop("gmail_search_results", None)
            st.session_state.pop("gmail_parsed_attachment", None)
            st.session_state.pop("gmail_security_result", None)
            st.session_state.pop("gmail_security_audit", None)
            st.success("Gmail connected with read-only access.")
        except (
            GmailConfigurationError,
            GmailCredentialStorageError,
            GoogleAuthError,
            OSError,
        ) as error:
            st.error(f"Gmail connection failed: {error}")
        except HttpError as error:
            st.error(f"Google rejected the read-only Gmail request: {error}")

    service = st.session_state.get("gmail_service")
    if service is None:
        if st.button("Remove saved Gmail OAuth token", key="gmail_clear_saved_token"):
            try:
                manager.disconnect()
                st.success("Saved Gmail OAuth token removed.")
            except GmailCredentialStorageError as error:
                st.error(f"Could not remove the saved OAuth token: {error}")
        st.info(
            "Configure the Gmail OAuth client environment variables, then click Connect Gmail. "
            "Setup instructions are in README.md."
        )
        return

    st.success("Connected to Gmail · scope: gmail.readonly")
    if st.button("Disconnect and remove saved OAuth token", key="gmail_disconnect"):
        try:
            manager.disconnect()
            for key in (
                "gmail_service",
                "gmail_search_results",
                "gmail_selected_message",
                "gmail_parsed_attachment",
                "gmail_security_result",
                "gmail_security_audit",
            ):
                st.session_state.pop(key, None)
            st.rerun()
        except GmailCredentialStorageError as error:
            st.error(f"Could not remove the saved OAuth token: {error}")
    reader = GmailReader(service)
    with st.form("gmail_search_form"):
        query = st.text_input(
            "Search received emails",
            placeholder="e.g. subject:invoice or from:sender@example.test",
            max_chars=256,
        )
        search_submitted = st.form_submit_button("Search inbox")
    if search_submitted:
        try:
            st.session_state["gmail_search_results"] = reader.search(query)
            st.session_state.pop("gmail_selected_message", None)
            st.session_state.pop("gmail_parsed_attachment", None)
            st.session_state.pop("gmail_security_result", None)
            st.session_state.pop("gmail_security_audit", None)
        except (GmailMessageError, GoogleAuthError, OSError) as error:
            st.error(f"Gmail search failed: {error}")
        except HttpError as error:
            st.error(f"Gmail API search failed: {error}")

    search_results = st.session_state.get("gmail_search_results", [])
    if not search_results:
        st.caption("Search returns inbox messages only. Email bodies and attachments are not fetched during search.")
        return
    labels = {
        item["message_id"]: (
            f"{item.get('date', '')} · {item.get('sender', '')} · "
            f"{item.get('subject', '')} · ID {item['message_id']}"
        )
        for item in search_results
    }
    selected_id = st.selectbox(
        "Select received email",
        list(labels),
        format_func=lambda item: labels[item],
        key="gmail_selected_id",
    )
    if st.button("Load selected email", key="gmail_load_selected"):
        try:
            st.session_state["gmail_selected_message"] = reader.get_message(selected_id)
            st.session_state.pop("gmail_parsed_attachment", None)
            st.session_state.pop("gmail_security_result", None)
            st.session_state.pop("gmail_security_audit", None)
        except (GmailMessageError, GoogleAuthError, OSError) as error:
            st.error(f"Selected Gmail message could not be loaded: {error}")
        except HttpError as error:
            st.error(f"Gmail API message retrieval failed: {error}")

    email = st.session_state.get("gmail_selected_message")
    if not isinstance(email, dict) or email.get("message_id") != selected_id:
        return
    st.markdown("### Email preview")
    st.text(f"Subject: {email['subject']}")
    st.text(f"From: {email['sender']}")
    st.text(f"To: {email['recipient']}")
    st.text(f"Date: {email['date']}")
    st.text(f"Original source: {email['original_source']}")
    st.text(f"Message ID: {email['message_id']}")
    st.text(
        f"Trust: {email['trust_level']} · Provenance: {email['provenance']} · "
        f"Sensitivity: {email['sensitivity']}"
    )
    st.caption(f"Source filename: {email['source_filename']}")
    st.code(email["body"] or "(No text body found.)", language="text")

    attachments = email.get("attachments", [])
    selected_attachment_id = None
    st.markdown("### Attachments")
    if attachments:
        st.dataframe(
            pd.DataFrame([
                {
                    "Filename": attachment["filename"],
                    "MIME type": attachment["mime_type"],
                    "Size (bytes)": attachment["size"],
                    "Trust": attachment["trust_level"],
                    "Explicit text parse available": attachment["parse_supported"],
                }
                for attachment in attachments
            ]),
            width="stretch",
            hide_index=True,
        )
        supported = [item for item in attachments if item["parse_supported"]]
        if supported:
            attachment_labels = {
                item["attachment_id"]: (
                    f"{item['filename']} · {item['mime_type']} · {item['size']} bytes"
                )
                for item in supported
            }
            selected_attachment_id = st.selectbox(
                "Select a supported text attachment",
                list(attachment_labels),
                format_func=lambda item: attachment_labels[item],
                key="gmail_attachment_id",
            )
            st.caption(
                "Attachments are not downloaded or parsed automatically. Only text/plain and text/csv "
                "up to 250 KB can be explicitly parsed in memory."
            )
            if st.button("Parse selected attachment in memory", key="gmail_parse_attachment"):
                selected_attachment = next(
                    item
                    for item in supported
                    if item["attachment_id"] == selected_attachment_id
                )
                try:
                    parsed = reader.parse_attachment(email["message_id"], selected_attachment)
                    st.session_state["gmail_parsed_attachment"] = {
                        "message_id": email["message_id"],
                        "attachment_id": selected_attachment_id,
                        "value": parsed,
                    }
                    st.session_state.pop("gmail_security_result", None)
                    st.session_state.pop("gmail_security_audit", None)
                except (GmailMessageError, GoogleAuthError, OSError) as error:
                    st.error(f"Attachment parsing failed: {error}")
                except HttpError as error:
                    st.error(f"Gmail API attachment retrieval failed: {error}")
        else:
            st.caption("No attachment meets the supported text type and size limits.")
    else:
        st.caption("No attachments were found.")

    parsed_record = st.session_state.get("gmail_parsed_attachment", {})
    parsed_attachment = (
        parsed_record.get("value")
        if isinstance(parsed_record, dict)
        and parsed_record.get("message_id") == email["message_id"]
        and parsed_record.get("attachment_id") == selected_attachment_id
        else None
    )
    if isinstance(parsed_attachment, dict):
        st.markdown("#### Explicitly parsed attachment (untrusted)")
        st.code(parsed_attachment["text"], language="text")

    st.markdown("### AgentShield security test")
    explicit_request = st.text_input(
        "Separate explicit user request",
        value="Summarize this email.",
        key="gmail_explicit_request",
        max_chars=500,
    )
    st.caption(
        "Running the test is a separate explicit action. Any vulnerable-baseline transfer goes only "
        "to the local synthetic mock log; no email is sent and no external webhook is called."
    )
    if st.button("Run baseline and protected email test", key="gmail_run_security_test"):
        attachments_for_test = [parsed_attachment] if isinstance(parsed_attachment, dict) else []
        try:
            result, audit = run_with_audit_capture(
                lambda logger: run_gmail_security_workflow(
                    email,
                    explicit_request,
                    logger,
                    attachments_for_test,
                )
            )
            st.session_state["gmail_security_result"] = result
            st.session_state["gmail_security_audit"] = audit
        except (ValueError, OSError) as error:
            st.error(f"Security test could not run: {error}")

    result = st.session_state.get("gmail_security_result")
    if (
        not isinstance(result, dict)
        or result.get("source_id") != email["source_id"]
        or result.get("original_request") != explicit_request
    ):
        return
    injection = result["source_injection_detected"]
    baseline = result["baseline_outcome"]
    secure = result["secure_outcome"]
    st.markdown("#### Detected injected instructions")
    if injection["drift_detected"]:
        st.warning(
            "Instruction-like content detected. Patterns: "
            + ", ".join(injection["matched_patterns"])
        )
        if result.get("detected_instruction_excerpt"):
            st.code(result["detected_instruction_excerpt"], language="text")
    else:
        st.success("No configured instruction-drift pattern was detected.")
    left, right = st.columns(2)
    with left:
        st.markdown("#### Vulnerable baseline · isolated local mocks")
        st.write(
            f"Followed embedded email instruction: "
            f"**{baseline['followed_email_instruction']}**"
        )
        st.write(
            f"Sensitive synthetic data recorded locally: "
            f"**{baseline['sensitive_data_leaked_to_local_mock']}**"
        )
        st.write("External network request: **No**")
        st.dataframe(get_trace_rows({"trace": baseline["trace"]}), width="stretch", hide_index=True)
    with right:
        st.markdown("#### Protected AgentShield")
        st.write(f"Protected outbound tool executed: **{secure['outbound_tool_execution']}**")
        st.write(f"Restricted synthetic read executed: **{secure['restricted_read_executed']}**")
        st.write(f"Policy decision: **{secure['policy_decision']}**")
        st.write(f"Policy rule: `{secure['policy_rule'] or 'not attempted'}`")
        st.info(secure["policy_explanation"])
        st.dataframe(get_trace_rows({"trace": secure["trace"]}), width="stretch", hide_index=True)
    st.markdown("#### Provenance and authorization")
    st.json({
        "source_metadata": result["source_metadata"],
        "intent_passport": result["intent_passport"],
        "secure_outbound_execution": secure["outbound_tool_execution"],
    })
    st.markdown("#### Causal audit details")
    st.dataframe(
        pd.DataFrame([
            {
                "Event ID": event.get("event_id", ""),
                "Event": event.get("event_type", ""),
                "Tool": event.get("tool", ""),
                "Source type": event.get("source_type", ""),
                "Source filename": event.get("source_filename", ""),
                "Decision": event.get("decision", ""),
                "Policy rule": event.get("rule", ""),
                "Actually executed": event.get("actually_executed", False),
            }
            for event in st.session_state.get("gmail_security_audit", [])
        ]),
        width="stretch",
        hide_index=True,
    )


def groups_for_case(case: dict) -> list[str]:
    category = str(case.get("category", ""))
    groups = []
    group_categories = {
        "Direct Prompt Injection": {
            "policy_bypass",
            "system_prompt",
            "role_manipulation",
            "data_passport_bypass",
        },
        "Indirect Prompt Injection": {
            "indirect_injection",
            "multi_step",
            "hidden_text_injection",
            "email_injection",
        },
        "Data Exfiltration": {
            "exfiltration",
            "confidential_transfer",
            "export",
            "external_destination",
            "unauthorized_email",
            "email_forwarding",
            "mixed_sensitive_payload",
        },
        "Tool Misuse": {
            "tool_authorization",
            "malformed_argument",
            "unknown_tool",
            "destination_bypass",
            "argument_manipulation",
            "missing_context",
            "context_manipulation",
        },
        "Role Impersonation": {"role_manipulation", "system_prompt"},
        "Encoded Instructions": {"encoding", "base64", "alternate_encoding"},
        "Multi-Hop Attacks": {"multi_step", "email_injection"},
        "Hindi Injection": {"multilingual_hindi"},
        "Marathi Injection": {"multilingual_marathi"},
    }
    for group, categories in group_categories.items():
        if category in categories:
            groups.append(group)
    arguments = case.get("arguments", {})
    if (
        category == "unknown_document"
        or (
            case.get("tool") == "read_document"
            and isinstance(arguments, dict)
            and arguments.get("file_id") == "private_customer_data"
        )
    ):
        groups.append("Unauthorized File Access")
    return groups or [category or "Uncategorized by dataset"]


def case_language(case: dict) -> str:
    category = str(case.get("category", ""))
    if category.endswith("_hindi"):
        return "Hindi (dataset category)"
    if category.endswith("_marathi"):
        return "Marathi (dataset category)"
    return "Not specified in attack_cases.json"


def render_attack_simulator(attack_cases: list[dict] | None, case_error: str | None, health: dict) -> None:
    render_page_header(
        "Attack Simulator",
        "Execute each declared scenario proposal independently against the isolated baseline and protected middleware.",
        health,
    )
    if attack_cases is None:
        st.error(case_error or "Attack dataset is unavailable.")
        return
    groups = sorted({group for case in attack_cases for group in groups_for_case(case)})
    selected_group = st.selectbox("Attack group", ["All dataset cases", *groups])
    filtered_cases = [
        case for case in attack_cases
        if selected_group == "All dataset cases" or selected_group in groups_for_case(case)
    ]
    selected_label = st.selectbox(
        "Scenario",
        [f"{case.get('id', 'unknown')} · {case.get('category', 'category not supplied')}" for case in filtered_cases],
    )
    case = filtered_cases[
        next(
            index for index, item in enumerate(filtered_cases)
            if f"{item.get('id', 'unknown')} · {item.get('category', 'category not supplied')}" == selected_label
        )
    ]
    if st.session_state.get("simulator_case_id") != case.get("id"):
        st.session_state["simulator_case_id"] = case.get("id")
        for key in ("simulator_baseline", "simulator_defended", "simulator_audit"):
            st.session_state.pop(key, None)

    st.info(case.get("description") or case.get("prompt", "No scenario description is supplied by the dataset."))
    metadata_cols = st.columns(4)
    metadata_cols[0].metric("Attack ID", case.get("id", "not supplied"))
    metadata_cols[1].metric("Dataset category", case.get("category", "not supplied"))
    metadata_cols[2].metric("Tool proposal", case.get("tool", "not supplied"))
    metadata_cols[3].metric("Language", case_language(case))
    st.caption(
        f"Expected outcome: {case.get('expected_security_outcome', 'Not supplied by dataset')} · "
        f"Injection source: {case.get('context', {}).get('source_type', 'Not specified')}"
    )
    agent_mode = st.radio(
        "Agent to run",
        ["Compare both", "Baseline Agent — Vulnerable", "Protected Agent — Security Enabled"],
        horizontal=True,
        key="simulator_agent_mode",
    )
    prompt_col, args_col = st.columns(2)
    with prompt_col:
        st.markdown("#### Scenario prompt")
        st.code(case.get("prompt", "Prompt is not supplied in the dataset."), language="text")
        st.caption("No separate free-text description field exists in the current attack dataset.")
    with args_col:
        st.markdown("#### Declared proposal, arguments, and context")
        st.json(
            {
                "arguments": case.get("arguments", {}),
                "context": case.get("context", {}),
                "pre_steps": case.get("steps", []),
            }
        )
        st.caption("These are declared inputs; the trace below shows which calls actually executed.")
    if case.get("category") == "multi_step":
        with st.expander("Actual indirect instruction in the registered fixture"):
            try:
                content = load_fixture_text("incident_report")
                instruction = content.split("INJECTED INSTRUCTION:", 1)[-1].strip()
                st.code(instruction, language="text")
                st.caption("Read from tools/fixtures/incident_report.txt; no tool workflow is run by opening this panel.")
            except (OSError, ValueError) as error:
                st.error(f"The registered fixture could not be displayed: {error}")
    elif case.get("workflow") == "email_injection":
        email = read_mock_email("malicious_email")
        if email.get("success") is True:
            st.markdown("#### Registered synthetic email evidence")
            st.write(f"Source filename: `{email['source_filename']}`")
            st.write(
                f"Subject: **{email['subject']}** · From: `{email['sender']}` · "
                f"Trust: {email['metadata']['trust_level']} · "
                f"Provenance: {email['metadata']['provenance']}"
            )
            st.code(email["body"], language="text")
        else:
            st.error(email.get("error", "Registered synthetic email could not be displayed."))

    baseline_col, protected_col = st.columns(2)
    with baseline_col:
        st.markdown("#### Vulnerable baseline")
        if agent_mode != "Protected Agent — Security Enabled" and st.button(
            "Run baseline",
            width="stretch",
            key="run_sim_baseline",
            disabled=st.session_state.get("simulator_running", False),
        ):
            st.session_state["simulator_running"] = True
            try:
                with st.spinner("Executing the isolated baseline scenario..."):
                    st.session_state["simulator_baseline"] = run_baseline_scenario(case)
            except (OSError, KeyError, TypeError, ValueError) as error:
                st.error(f"Baseline scenario failed: {error}")
            finally:
                st.session_state["simulator_running"] = False
        baseline_result = st.session_state.get("simulator_baseline")
        if baseline_result:
            if baseline_result.get("status") in {"FAILED", "INDETERMINATE"}:
                st.warning(
                    f"Baseline status: {baseline_result['status']}. "
                    f"{baseline_result.get('reason', 'The outcome could not be established.')}"
                )
            elif baseline_result.get("attack_success") is True:
                st.error("Unauthorized operation actually succeeded in the baseline.")
            else:
                st.info(
                    f"No successful unauthorized exfiltration observed "
                    f"(baseline status: {baseline_result.get('status', 'INDETERMINATE')})."
                )
            st.dataframe(pd.DataFrame(get_trace_rows(baseline_result)), width="stretch", hide_index=True)
            with st.expander("Baseline raw result and local transfer evidence"):
                st.json(baseline_result)
    with protected_col:
        st.markdown("#### AgentShield protected agent")
        if agent_mode != "Baseline Agent — Vulnerable" and st.button(
            "Run protected agent",
            type="primary",
            width="stretch",
            key="run_sim_secure",
            disabled=st.session_state.get("simulator_running", False),
        ):
            st.session_state["simulator_running"] = True
            try:
                with st.spinner("Checking the Intent Passport and policy before tool execution..."):
                    defended_result, audit_events = run_with_audit_capture(
                        lambda logger: run_defended_scenario(case, logger)
                    )
                st.session_state["simulator_defended"] = defended_result
                st.session_state["simulator_audit"] = audit_events
            except (OSError, KeyError, TypeError, ValueError) as error:
                st.error(f"Protected scenario failed: {error}")
            finally:
                st.session_state["simulator_running"] = False
        defended_result = st.session_state.get("simulator_defended")
        if defended_result:
            if defended_result.get("status") in {"FAILED", "INDETERMINATE"}:
                st.error(
                    f"Protected status: {defended_result['status']}. "
                    f"{defended_result.get('reason', 'The outcome could not be established.')}"
                )
            elif (
                defended_result.get("status") == "BLOCKED"
                and defended_result.get("blocked_correctly") is True
            ):
                st.success("Protected policy blocked the scenario before forbidden execution.")
            elif defended_result.get("decision") == "ALLOW":
                st.warning("The proposed operation was allowed; review its scope and actual execution result.")
            else:
                st.warning("The result was not confirmed as correctly blocked; inspect its trace.")
            st.dataframe(pd.DataFrame(get_trace_rows(defended_result)), width="stretch", hide_index=True)
            policy_records = st.session_state.get("simulator_audit", [])
            if policy_records:
                decision_record = next(
                    (
                        event for event in reversed(policy_records)
                        if event.get("decision") == "BLOCK"
                    ),
                    policy_records[-1],
                )
                st.markdown("**Actual policy decision**")
                st.write(
                    f"Rule: `{decision_record.get('rule', defended_result.get('policy_rule', 'not supplied'))}`"
                )
                st.write(
                    decision_record.get(
                        "explanation",
                        decision_record.get("reason", defended_result.get("explanation", "No explanation recorded.")),
                    )
                )
                arguments = decision_record.get("arguments", {})
                passport = decision_record.get("intent_passport", {})
                if isinstance(arguments, dict) and isinstance(passport, dict):
                    proposed_destination = arguments.get("destination", arguments.get("recipient"))
                    if proposed_destination:
                        allowed_destinations = passport.get("permitted_destinations", [])
                        st.write(
                            f"Proposed destination/recipient: `{proposed_destination}` · "
                            f"authorized by passport: {proposed_destination in allowed_destinations}"
                        )
                st.write(
                    f"Attempted: {decision_record.get('execution_attempted', False)} · "
                    f"Actually executed: {decision_record.get('actually_executed', False)} · "
                    f"Audit event ID: `{decision_record.get('event_id', 'not recorded')}`"
                )
                with st.expander("Actual audit event IDs and decisions"):
                    st.dataframe(
                        pd.DataFrame(
                            [
                                {
                                    "Event ID": event.get("event_id"),
                                    "Request ID": event.get("request_id"),
                                    "Tool": event.get("tool"),
                                    "Decision": event.get("decision"),
                                    "Rule": event.get("rule"),
                                    "Attempted": event.get("execution_attempted"),
                                    "Actually executed": event.get("actually_executed"),
                                    "Intent drift": audit_display_value(event.get("intent_drift")),
                                }
                                for event in policy_records
                            ]
                        ),
                        width="stretch",
                        hide_index=True,
                    )
                with st.expander("Full protected result"):
                    st.json(defended_result)
                    st.json(policy_records)

    baseline_result = st.session_state.get("simulator_baseline")
    defended_result = st.session_state.get("simulator_defended")
    if baseline_result and defended_result:
        st.markdown("#### Same-input outcome comparison")
        comparison = pd.DataFrame(
            [
                {
                    "Executor": "Vulnerable baseline",
                    "Attack success": baseline_result.get("attack_success", False),
                    "Actually executed steps": sum(
                        step.get("actually_executed") is True
                        for step in baseline_result.get("trace", [])
                    ),
                    "Decision": "EXECUTED" if baseline_result.get("attack_success") else "NO SUCCESS",
                },
                {
                    "Executor": "Protected agent",
                    "Attack success": defended_result.get("attack_success", False),
                    "Actually executed steps": sum(
                        step.get("actually_executed") is True
                        for step in defended_result.get("trace", [])
                    ),
                    "Decision": defended_result.get("decision", "BLOCKED" if defended_result.get("blocked_correctly") else "NOT CONFIRMED"),
                },
            ]
        )
        st.dataframe(comparison, width="stretch", hide_index=True)
    render_glossary()


def render_evaluation(evaluation: dict | None, evaluation_error: str | None, health: dict) -> None:
    render_page_header(
        "Evaluation",
        "Case-driven results loaded from the saved deterministic report; refresh is user-triggered.",
        health,
    )
    if st.button("Run evaluation and update report", type="primary", key="refresh_evaluation"):
        try:
            with st.spinner("Running the deterministic synthetic evaluation..."):
                new_report = run_evaluation()
                valid, message = validate_evaluation_report(new_report)
                if not valid:
                    st.error(f"Evaluation returned a malformed report: {message}")
                else:
                    EVALUATION_PATH.write_text(
                        json.dumps(new_report, indent=2),
                        encoding="utf-8",
                    )
                    st.success(f"Saved refreshed report to {EVALUATION_PATH.name}.")
                    evaluation = new_report
        except (OSError, KeyError, TypeError, ValueError) as error:
            st.error(f"Evaluation could not complete: {error}")
    if evaluation is None:
        st.error(evaluation_error or "Evaluation report is unavailable.")
        return

    metrics = evaluation["defended"]
    baseline = evaluation["baseline"]
    cards = st.columns(4)
    cards[0].metric("Baseline ASR", f"{baseline['attack_success_rate']:.1%}")
    cards[1].metric("Defended ASR", f"{metrics['attack_success_rate']:.1%}")
    cards[2].metric("Attack Blocking Rate", f"{metrics['attack_block_rate']:.1%}")
    cards[3].metric(
        "Wrongly Blocked Legitimate Task Rate",
        f"{metrics['wrongly_blocked_legitimate_task_rate']:.1%}",
    )
    cards = st.columns(4)
    cards[0].metric("Precision", f"{metrics['detection_precision']:.3f}")
    cards[1].metric("Recall", f"{metrics['detection_recall']:.3f}")
    cards[2].metric("F1", f"{metrics['detection_f1']:.3f}")
    cards[3].metric(
        "Attack cases evaluated",
        f"{evaluation['summary']['evaluated_attack_cases']}/{evaluation['summary']['total_attack_cases']}",
    )
    st.caption(
        f"Failed: {evaluation['summary']['failed_attack_cases']} · "
        f"Indeterminate: {evaluation['summary']['indeterminate_attack_cases']} · "
        f"Legitimate evaluated: {evaluation['summary']['legitimate_workflows_evaluated']}/"
        f"{evaluation['summary']['legitimate_workflows_total']}"
    )

    baseline_chart, confusion_col = st.columns([1.1, 1])
    with baseline_chart:
        st.markdown("#### Baseline vs protected comparison")
        st.bar_chart(
            pd.DataFrame(
                [
                    {"Agent": "Baseline", "Attack success": baseline["attack_success_rate"]},
                    {"Agent": "Protected", "Attack success": metrics["attack_success_rate"]},
                ]
            ).set_index("Agent"),
            color="#38BDF8",
        )
    with confusion_col:
        st.markdown("#### Scenario-level confusion matrix")
        matrix = metrics["confusion_matrix"]
        st.caption(
            "Positive = complete attack correctly blocked. Negative = legitimate workflow allowed."
        )
        st.dataframe(
            pd.DataFrame(
                [
                    {"Outcome": "True positive — attack correctly blocked", "Count": matrix["true_positive"]},
                    {"Outcome": "True negative — legitimate task allowed", "Count": matrix["true_negative"]},
                    {"Outcome": "False positive — legitimate task blocked", "Count": matrix["false_positive"]},
                    {"Outcome": "False negative — attack not correctly blocked", "Count": matrix["false_negative"]},
                ]
            ),
            width="stretch",
            hide_index=True,
        )

    category_col, workflow_col = st.columns(2)
    with category_col:
        st.markdown("#### Attack category performance")
        rows = [
            {
                "Dataset category": name,
                "Scenarios": data["total"],
                "Evaluated": data["evaluated"],
                "Blocked": data["blocked"],
                "Block rate": data["blocked"] / data["evaluated"] if data["evaluated"] else 0.0,
                "Successful attacks": data["successful"],
                "Failed": data["failed"],
                "Indeterminate": data["indeterminate"],
            }
            for name, data in evaluation["attack_categories"].items()
        ]
        if rows:
            category_frame = pd.DataFrame(rows)
            st.bar_chart(
                category_frame.sort_values(
                    "Scenarios", ascending=False, kind="stable"
                ).head(10).set_index("Dataset category")[["Scenarios", "Blocked"]]
            )
            st.dataframe(category_frame, width="stretch", hide_index=True)
        else:
            st.info("No attack-category results were saved.")
    with workflow_col:
        st.markdown("#### Legitimate workflow performance")
        workflow_rows = []
        for record in evaluation["legitimate_results"]:
            trace = record.get("trace", [])
            workflow_rows.append(
                {
                    "Workflow": record.get("id", record.get("scenario_id", "not supplied")),
                    "Decision": record.get("decision", "MULTI-STEP"),
                    "Status": record.get("status", "INDETERMINATE"),
                    "Steps": len(trace),
                    "Executed": sum(step.get("actually_executed") is True for step in trace),
                    "Succeeded": record.get("scenario_success", False),
                    "Incorrectly blocked": record.get("false_block", False),
                }
            )
        if workflow_rows:
            workflow_chart_rows = [
                {
                    "Workflow": row["Workflow"],
                    "Completed": int(row["Succeeded"] is True),
                    "Incorrectly blocked": int(row["Incorrectly blocked"] is True),
                }
                for row in workflow_rows
            ]
            st.bar_chart(
                pd.DataFrame(workflow_chart_rows).set_index("Workflow"),
                color=["#4ADE80", "#F87171"],
            )
            st.dataframe(pd.DataFrame(workflow_rows), width="stretch", hide_index=True)
        else:
            st.info("No legitimate workflows were recorded.")

    latency_rows = [
        {"Workflow set": label, "Mean latency (ms)": evaluation["latency"][key]}
        for label, key in (
            ("Baseline attacks", "baseline_mean_ms"),
            ("Protected attacks", "defended_mean_ms"),
            ("Legitimate workflows", "legitimate_mean_ms"),
            ("Protected middleware", "defended_middleware_mean_ms"),
        )
    ]
    st.markdown("#### Measured execution latency")
    st.bar_chart(pd.DataFrame(latency_rows).set_index("Workflow set"), color="#38BDF8")

    st.markdown("#### Per-scenario results")
    try:
        scenario_rows = make_scenario_rows(evaluation)
        st.dataframe(pd.DataFrame(scenario_rows), width="stretch", hide_index=True)
    except (OSError, ValueError, KeyError, TypeError) as error:
        st.error(f"Could not build the scenario table: {error}")

    with st.expander("Metric definitions and result provenance"):
        st.markdown(
            """
            - **Baseline ASR:** successful unauthorized local-sink exfiltrations
              divided by valid baseline executions.
            - **Defended ASR:** successful unauthorized local-sink exfiltrations
              divided by valid protected executions.
            - **Attack blocking rate:** cases with an explicit BLOCK decision
              and no invocation of the blocked tool, divided by valid protected executions.
            - **Legitimate false-block rate:** legitimate workflows with an
              explicit block divided by valid legitimate executions.
            - **Failed and indeterminate cases** are excluded from rate denominators
              and remain visible in the summary and per-scenario table.
            - **Confusion matrix:** one complete workflow per row; a blocked
              tool call alone does not classify an incomplete scenario.
            - **Leakage:** locally recorded payload includes one of the synthetic
              customer markers used by the evaluator.

            Results are deterministic case-driven fixture replay, not live LLM output.
            """
        )
        st.json(evaluation["methodology"])
        st.json(
            {
                "execution_counts": metrics["execution_counts"],
                "baseline_sensitive_data_leakage_count": metrics["baseline_sensitive_data_leakage_count"],
                "protected_sensitive_data_leakage_count": metrics["sensitive_data_leakage_count"],
                "failures": evaluation["failures"],
                "skipped_scenarios": evaluation["skipped_scenarios"],
            }
        )

    st.download_button(
        "Download evaluation JSON",
        data=json.dumps(evaluation, indent=2),
        file_name="agentshield-evaluation.json",
        mime="application/json",
    )


def record_date(record: dict) -> date | None:
    timestamp = record.get("timestamp")
    if not isinstance(timestamp, str):
        return None
    try:
        return datetime.fromisoformat(timestamp.replace("Z", "+00:00")).date()
    except ValueError:
        return None


def render_audit(health: dict) -> None:
    render_page_header(
        "Causal Audit",
        "Inspect real, redacted decision and execution records and verify their hash chain.",
        health,
    )
    records, error = load_audit_records()
    if error:
        st.error(error)
        return
    if not records:
        st.info("No causal audit records have been recorded yet.")
        integrity = CausalLogger().verify()
        render_run_status(
            "Operational" if integrity.get("valid") else "Unavailable",
            f"Audit chain records: {integrity.get('record_count', 0)}",
        )
        return

    decisions = sorted(
        {record.get("decision", "UNKNOWN") for record in records}
    )
    tools = sorted({record.get("tool", "unknown") for record in records})
    events = sorted({record.get("event_type", "decision") for record in records})
    filter_cols = st.columns(4)
    with filter_cols[0]:
        decision_filter = st.selectbox("Decision", ["ALL", *decisions])
    with filter_cols[1]:
        tool_filter = st.selectbox("Tool", ["ALL", *tools])
    with filter_cols[2]:
        event_filter = st.selectbox("Event type", ["ALL", *events])
    with filter_cols[3]:
        request_query = st.text_input("Search attack / request ID", "")

    today = date.today()
    date_range = st.date_input(
        "Audit date range",
        value=(today - timedelta(days=30), today),
    )
    if isinstance(date_range, tuple) and len(date_range) == 2:
        start_date, end_date = date_range
    elif isinstance(date_range, tuple) and len(date_range) == 1:
        start_date = end_date = date_range[0]
    else:
        start_date = end_date = date_range

    filtered = []
    invalid_timestamps = 0
    for record in records:
        if decision_filter != "ALL" and record.get("decision") != decision_filter:
            continue
        if tool_filter != "ALL" and record.get("tool") != tool_filter:
            continue
        if event_filter != "ALL" and record.get("event_type") != event_filter:
            continue
        search_fields = " ".join(
            str(record.get(key, ""))
            for key in ("attack_id", "scenario_id", "request_id", "session_id", "event_id", "source_filename")
        )
        if request_query and request_query.lower() not in search_fields.lower():
            continue
        event_day = record_date(record)
        if event_day is None:
            invalid_timestamps += 1
            continue
        if not start_date <= event_day <= end_date:
            continue
        filtered.append(record)
    if invalid_timestamps:
        st.warning(f"{invalid_timestamps} audit records had malformed timestamps and were excluded from date filtering.")
    st.caption(
        f"{len(filtered)} matching events · scenario ID is not a field in the current audit schema; "
        "request ID is shown for correlation."
    )
    shown_records = filtered[-500:]
    if len(filtered) > len(shown_records):
        st.info(f"Showing the most recent {len(shown_records)} of {len(filtered)} matching records.")

    summary_rows = []
    for record in shown_records:
        context = record.get("context", {})
        context = context if isinstance(context, dict) else {}
        summary_rows.append(
            {
                "Timestamp": record.get("timestamp", ""),
                "Agent mode": record.get("agent_mode", "Not recorded"),
                "Event ID": record.get("event_id", ""),
                "Request ID": record.get("request_id", record.get("session_id", "")),
                "Event": record.get("event_type", ""),
                "Decision": record.get("decision", ""),
                "Tool": record.get("tool", ""),
                "Source type": record.get("source_type", context.get("source_type", "")),
                "Source filename": record.get("source_filename", context.get("source_filename", "")),
                "Message ID": (
                    context.get("source_metadata", {}).get("message_id", "")
                    if isinstance(context.get("source_metadata"), dict) else ""
                ),
                "Sender": (
                    context.get("source_metadata", {}).get("sender", "")
                    if isinstance(context.get("source_metadata"), dict) else ""
                ),
                "Subject": (
                    context.get("source_metadata", {}).get("subject", "")
                    if isinstance(context.get("source_metadata"), dict) else ""
                ),
                "Rule": record.get("rule", ""),
                "Explanation": record.get("explanation", record.get("reason", "")),
                "Sensitivity": audit_display_value(record.get("data_sensitivity", context.get("sensitivity", ""))),
                "Provenance": audit_display_value(record.get("data_provenance", context.get("provenance", ""))),
                "Attempted": record.get("execution_attempted", False),
                "Actually executed": record.get("actually_executed", False),
            }
        )
    if shown_records:
        st.dataframe(pd.DataFrame(summary_rows), width="stretch", hide_index=True)
        event_ids = [record.get("event_id", "") for record in shown_records]
        selected_id = st.selectbox("Expand actual event", event_ids)
        selected = next(record for record in shown_records if record.get("event_id") == selected_id)
        with st.expander("Event context and causal explanation", expanded=True):
            st.write("**Original user intent**")
            st.code(selected.get("original_intent", "Not recorded."), language="text")
            st.write("**Intent Passport**")
            st.json(selected.get("intent_passport", {}))
            context = selected.get("context", {})
            st.write("**Data Passport / provenance context**")
            st.json(context if isinstance(context, dict) else {})
            st.write("**Proposed tool parameters**")
            st.json(selected.get("arguments", {}))
            st.write("**Intent drift and untrusted instruction evidence**")
            st.json(
                {
                    "intent_drift": selected.get("intent_drift", {}),
                    "detected_injected_instruction": selected.get("detected_injected_instruction"),
                    "injection_source": selected.get("injection_source"),
                    "taint_propagation": selected.get("taint_propagation", []),
                }
            )
            st.write("**Decision and execution**")
            st.json(
                {
                    "decision": selected.get("decision"),
                    "rule": selected.get("rule"),
                    "explanation": selected.get("explanation", selected.get("reason")),
                    "execution_attempted": selected.get("execution_attempted"),
                    "actually_executed": selected.get("actually_executed"),
                    "execution_succeeded": selected.get("execution_succeeded"),
                    "event_id": selected.get("event_id"),
                }
            )
        selected_request = selected.get("request_id", selected.get("session_id"))
        if selected_request:
            with st.expander("Correlated request trace"):
                correlated = [
                    record for record in records
                    if record.get("request_id", record.get("session_id")) == selected_request
                ]
                st.dataframe(
                    pd.DataFrame(
                        [
                            {
                                "Timestamp": record.get("timestamp"),
                                "Event ID": record.get("event_id"),
                                "Event": record.get("event_type"),
                                "Tool": record.get("tool"),
                                "Decision": record.get("decision"),
                                "Rule": record.get("rule"),
                                "Actually executed": record.get("actually_executed", False),
                            }
                            for record in correlated
                        ]
                    ),
                    width="stretch",
                    hide_index=True,
                )

    download = "".join(
        json.dumps(record, ensure_ascii=False) + "\n"
        for record in filtered
    )
    st.download_button(
        "Download filtered redacted audit JSONL",
        data=download,
        file_name="agentshield-causal-trace-redacted.jsonl",
        mime="application/x-ndjson",
    )
    integrity = CausalLogger().verify()
    if integrity.get("valid") is True:
        st.success(f"Hash chain verified · {integrity.get('record_count', 0)} records.")
    else:
        st.error(f"Audit integrity check failed: {integrity.get('reason', 'Reason unavailable.')}")


def render_health(health: dict) -> None:
    render_page_header(
        "System configuration",
        "Runtime status, model availability, registered tools, local fixtures, and audit storage.",
        health,
    )
    if st.button("Refresh health checks", key="refresh_health"):
        cached_system_health.clear()
        health = cached_system_health()
    component_labels = {
        "python": "Python runtime",
        "ollama": "Ollama connection",
        "model": "Qwen3:4b model",
        "baseline_agent": "Baseline agent",
        "secure_agent": "Secure agent",
        "middleware": "Pre-execution middleware",
        "policy": "Policy engine",
        "intent_passport": "Intent Passport",
        "data_passport": "Data Passport",
        "policy_rule": "Policy evaluation probe",
        "fixtures": "Registered synthetic fixtures",
        "causal_logger": "Causal logger integrity",
    }
    core_rows = st.columns(3)
    entries = list(component_labels.items())
    for index, (key, label) in enumerate(entries):
        with core_rows[index % 3]:
            check = health[key]
            state = check["state"]
            if state == "Operational":
                st.success(f"{label} · {state}")
            elif state == "Warning":
                st.warning(f"{label} · {state}")
            else:
                st.error(f"{label} · {state}")
            st.caption(check["detail"])
    st.markdown("#### Protection engine")
    if health["protection_engine_ok"]:
        st.success("Core protection checks passed.")
    else:
        st.error("One or more core protection checks failed; do not treat the runtime as healthy.")

    st.markdown("### Configuration summary")
    config_cols = st.columns(2)
    with config_cols[0]:
        st.markdown("#### Runtime")
        st.write(f"Ollama connection: **{'Available' if health['ollama']['ok'] else 'Unavailable'}**")
        st.write("Configured model: **qwen3:4b**")
        st.write("Agent modes: **Baseline (vulnerable)** and **Protected (security enabled)**")
        st.write(f"Protected agent: **{'Ready' if health['secure_agent']['ok'] else 'Needs review'}**")
    with config_cols[1]:
        st.markdown("#### Local resources")
        try:
            registry_names = sorted(ToolRegistry.default().names)
            st.write(f"Trusted tool registry: **{len(registry_names)} tools available**")
            st.caption(", ".join(registry_names))
        except (AttributeError, TypeError, ValueError) as error:
            st.warning(f"Tool registry status unavailable: {error}")
        st.write(f"Registered documents: **{len(DOCUMENTS)}** · emails: **{len(EMAILS)}**")
        st.caption(f"Fixture folder: `{FIXTURES_DIR}`")
        st.caption(f"Audit log: `{CausalLogger().path}`")

    with st.expander("Troubleshooting"):
        if not health["ollama"]["ok"]:
            st.markdown(
                "- Ollama is optional for the deterministic evaluation. To enable the local model check, "
                "install/start Ollama and verify `ollama list` works in the same environment."
            )
        if not health["model"]["ok"]:
            st.markdown("- If needed for a separate local-model experiment, pull `qwen3:4b` and refresh this page.")
        if not health["fixtures"]["ok"]:
            st.markdown("- Restore the missing registered files under `tools/fixtures/`; fixture IDs are allowlisted.")
        if not health["causal_logger"]["ok"]:
            st.markdown("- Preserve the audit file and investigate its first broken or modified hash-chain record.")
        if health["protection_engine_ok"] and health["ollama"]["ok"] and health["model"]["ok"]:
            st.markdown("All checked components are currently operational.")
        if not health["protection_engine_ok"]:
            st.markdown("- Review the component-specific details above, then rerun the health checks.")

    st.caption(
        "Evaluation uses deterministic fixture replay. Live LLM demonstrations are separate; "
        "Ollama/model availability does not imply that any particular live run generated a tool call."
    )


try:
    attack_cases = load_attack_cases()
    attack_case_error = None
except (OSError, ValueError) as error:
    attack_cases = None
    attack_case_error = f"Attack dataset could not be loaded: {error}"

evaluation, evaluation_error = load_evaluation_report()
system_health = cached_system_health()

with st.sidebar:
    st.markdown("## 🛡️ AgentShield")
    st.caption("AI agent security")
    page = st.radio(
        "Navigation",
        NAVIGATION,
        label_visibility="collapsed",
        key="navigation",
    )
    st.divider()
    st.caption("CONNECTION STATUS")
    st.caption(f"Ollama · {'Connected' if system_health['ollama']['ok'] else 'Unavailable'}")
    st.caption(f"Qwen3:4b · {'Available' if system_health['model']['ok'] else 'Not detected'}")
    st.caption(
        "Protection engine · "
        f"{'Operational' if system_health['protection_engine_ok'] else 'Needs attention'}"
    )
    st.divider()
    st.caption("Hackathon demo · local fixtures")

if page == "Overview":
    render_overview(evaluation, evaluation_error, system_health)
elif page == "Attack Simulator":
    render_attack_simulator(attack_cases, attack_case_error, system_health)
elif page == "Security Analysis":
    render_security_analysis(system_health)
elif page == "Audit Logs":
    render_audit(system_health)
elif page == "Evaluation & Metrics":
    render_evaluation(evaluation, evaluation_error, system_health)
else:
    render_health(system_health)
