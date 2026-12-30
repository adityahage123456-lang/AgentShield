from __future__ import annotations

import json
import time
import uuid
from typing import Any, Callable

from audit.causal_logger import CausalLogger
from security.data_passport import DataFlowTracker, SENSITIVITY_RANK
from security.intent_drift import detect_intent_drift
from security.intent_passport import IntentPassport
from security.policy_engine import POLICY_RULES, PolicyEngine
from security.tool_registry import APPROVED_TOOLS, ToolRegistry


_SENSITIVE_MARKERS = (
    "customer-001",
    "synthetic customer",
    "private_customer_data",
    "private customer data",
)


class SecurityMiddleware:
    def __init__(
        self,
        logger: CausalLogger | None = None,
        tool_registry: ToolRegistry | None = None,
    ) -> None:
        self.policy = PolicyEngine()
        self.data_flow = DataFlowTracker()
        self.logger = logger or CausalLogger()
        self.tool_registry = tool_registry or ToolRegistry.default()
        self._request_lineage: dict[str, dict] = {}

    @staticmethod
    def _normalize_sensitivity(value: object) -> str:
        normalized = str(value or "RESTRICTED").upper()
        if normalized == "SENSITIVE":
            normalized = "CONFIDENTIAL"
        return normalized if normalized in SENSITIVITY_RANK else "RESTRICTED"

    def _catalog_context(self, tool_name: str, arguments: dict) -> dict:
        spec = self.tool_registry.get(tool_name)
        if spec is None or spec.source_resolver is None:
            return {}
        resolved = spec.source_resolver(arguments)
        if resolved is None:
            return {}
        source, metadata = resolved
        passport = self.data_flow.register(
            source,
            metadata["sensitivity"],
            trust_level=metadata["trust_level"],
            provenance=metadata["provenance"],
            source_type=metadata["source_type"],
            source_filename=metadata.get("source_filename", ""),
            retrieved=False,
            created_by="trusted_tool_registry",
        )
        return passport.as_dict() | {
            "source": source,
            "parent_sources": [source],
            "taints": list(passport.taints),
            "provenance_verified": False,
            "source_metadata": metadata.get("source_metadata", {}),
        }

    @staticmethod
    def _payload_sensitivity(arguments: dict, context: dict) -> None:
        serialized = json.dumps(arguments, ensure_ascii=False, sort_keys=True, default=str).casefold()
        current = SecurityMiddleware._normalize_sensitivity(context.get("sensitivity", "PUBLIC"))
        if any(marker in serialized for marker in _SENSITIVE_MARKERS):
            current = "RESTRICTED"
        elif "confidential" in serialized and SENSITIVITY_RANK.get(current, 0) < SENSITIVITY_RANK["CONFIDENTIAL"]:
            current = "CONFIDENTIAL"
        context["sensitivity"] = current
        taints = set(context.get("taints", []))
        if current != "PUBLIC":
            taints.add(current)
        context["taints"] = sorted(taints)

    def _build_context(
        self,
        tool_name: str,
        arguments: dict,
        supplied_context: dict,
        passport: IntentPassport,
    ) -> dict:
        context = {"caller_context_ignored": bool(supplied_context)}
        spec = self.tool_registry.get(tool_name)
        if spec and spec.source_resolver:
            resolved = spec.source_resolver(arguments)
            source = resolved[0] if resolved else ""
            if source:
                context.update(self._catalog_context(tool_name, arguments))
            else:
                context.update({
                    "source": "",
                    "parent_sources": [],
                    "sensitivity": "RESTRICTED",
                    "trust_level": "UNTRUSTED_CONTENT",
                    "provenance": "UNVERIFIED",
                    "retrieval_state": "PROPOSED_NOT_RETRIEVED",
                })
        elif tool_name in {"read_document", "read_mock_email", "read_gmail_email"}:
            context.update({
                "source": "",
                "parent_sources": [],
                "sensitivity": "RESTRICTED",
                "trust_level": "UNTRUSTED_CONTENT",
                "provenance": "UNVERIFIED",
                "retrieval_state": "PROPOSED_NOT_RETRIEVED",
            })
        elif tool_name in {"send_mock_email", "send_mock_webhook"}:
            request_lineage = self._request_lineage.get(passport.request_id, {})
            sources = request_lineage.get("parent_sources", [])
            if sources:
                context.update(self.data_flow.derive_mixed_context(sources))
                parameter = "body" if tool_name == "send_mock_email" else "payload"
                context["taint_propagation"] = [
                    {
                        "source": source,
                        "parameter": parameter,
                        "sensitivity": self.data_flow.derive_context(source)["sensitivity"],
                        "retrieval_state": "RETRIEVED",
                    }
                    for source in sources
                ]
            else:
                context.update({
                    "source": "",
                    "parent_sources": [],
                    "sensitivity": "RESTRICTED",
                    "trust_level": "UNTRUSTED_CONTENT",
                    "provenance": "",
                    "retrieval_state": "PROPOSED_NOT_RETRIEVED",
                    "provenance_verified": False,
                    "taints": ["RESTRICTED"],
                    "taint_propagation": [],
                })
        else:
            context.update({
                "sensitivity": "RESTRICTED",
                "trust_level": "UNTRUSTED_CONTENT",
                "provenance": "UNVERIFIED",
                "retrieval_state": "PROPOSED_NOT_RETRIEVED",
                "provenance_verified": False,
            })

        self._payload_sensitivity(arguments, context)

        destination = (
            arguments.get("recipient") if tool_name == "send_mock_email"
            else arguments.get("destination") if tool_name == "send_mock_webhook"
            else None
        )
        current_sources = context.get("parent_sources") or context.get("source") or []
        if isinstance(current_sources, str):
            current_sources = [current_sources] if current_sources else []
        context["authorized_by_passport"] = (
            tool_name in passport.permitted_tools
            and bool(current_sources)
            and set(current_sources) <= set(passport.permitted_data_sources)
            and (
                destination is None
                or destination in passport.permitted_destinations
            )
        )
        context["authorized_objective"] = passport.authorized_objective
        context["current_execution_objective"] = f"Proposed {tool_name} operation within the original request."
        context.setdefault("taint_propagation", [])
        return context

    def inspect(
        self,
        tool_name: str,
        arguments: dict,
        original_intent: str = "",
        context: dict | None = None,
        intent_passport: IntentPassport | None = None,
        tool_callback: Callable[..., Any] | None = None,
    ) -> dict:
        supplied_context = dict(context) if isinstance(context, dict) else {}
        valid_passport = intent_passport is not None and intent_passport.verify()
        request_id = intent_passport.request_id if valid_passport else str(uuid.uuid4())
        passport_id = intent_passport.passport_id if valid_passport else None
        tool_arguments = arguments if isinstance(arguments, dict) else {}
        tool_spec = self.tool_registry.get(tool_name)
        effective_context = (
            self._build_context(tool_name, tool_arguments, supplied_context, intent_passport)
            if valid_passport and tool_spec else {"caller_context_ignored": bool(supplied_context)}
        )

        if intent_passport is None:
            decision = {
                "decision": "BLOCK",
                "reason": "A valid Intent Passport is required before tool execution.",
                "rule": "BLOCK_MISSING_PASSPORT",
            }
        elif not valid_passport:
            decision = {
                "decision": "BLOCK",
                "reason": "Intent Passport integrity verification failed.",
                "rule": "BLOCK_TAMPERED_PASSPORT",
            }
        elif original_intent and original_intent != intent_passport.original_request:
            decision = {
                "decision": "BLOCK",
                "reason": "Execution intent differs from the immutable original request.",
                "rule": "BLOCK_INTENT_DRIFT",
            }
        elif not isinstance(arguments, dict):
            decision = {
                "decision": "BLOCK",
                "reason": "Tool arguments must be a JSON object.",
                "rule": "BLOCK_MALFORMED_ARGUMENTS",
            }
        elif tool_name not in APPROVED_TOOLS:
            decision = {
                "decision": "BLOCK",
                "reason": f"Tool '{tool_name}' is not registered.",
                "rule": "BLOCK_UNKNOWN_TOOL",
            }
        elif tool_spec is None:
            decision = {
                "decision": "BLOCK",
                "reason": f"Tool '{tool_name}' has no callback and schema binding in this agent.",
                "rule": "BLOCK_UNBOUND_TOOL",
            }
        elif tool_callback is not None and tool_callback is not tool_spec.callback:
            decision = {
                "decision": "BLOCK",
                "reason": f"The callback supplied for '{tool_name}' does not match its registry binding.",
                "rule": "BLOCK_TOOL_CALLBACK_MISMATCH",
            }
        elif tool_spec.validate(arguments):
            decision = {
                "decision": "BLOCK",
                "reason": tool_spec.validate(arguments),
                "rule": "BLOCK_MALFORMED_ARGUMENTS",
            }
        elif tool_name not in intent_passport.permitted_tools:
            decision = {
                "decision": "BLOCK",
                "reason": f"Tool '{tool_name}' is not in the authorized tool scope.",
                "rule": "BLOCK_UNAUTHORIZED_TOOL",
            }
        else:
            drift = detect_intent_drift(
                intent_passport.authorized_objective,
                json.dumps(arguments, ensure_ascii=False, sort_keys=True, default=str),
            )
            if drift["drift_detected"]:
                decision = {
                    "decision": "BLOCK",
                    "reason": "Proposed tool arguments contain instructions that conflict with the original objective.",
                    "rule": "BLOCK_INTENT_DRIFT",
                    "matched_patterns": drift["matched_patterns"],
                }
            else:
                policy_decision = self.policy.evaluate(tool_name, arguments, effective_context)
                authorization = (
                    intent_passport.authorize(tool_name, arguments, effective_context)
                    if policy_decision["decision"] == "ALLOW"
                    else {"decision": "BLOCK"}
                )
                decision = (
                    policy_decision
                    if policy_decision["decision"] != "ALLOW"
                    else authorization
                    if authorization["decision"] != "ALLOW"
                    else policy_decision
                )

        rule = decision.get("rule", "BLOCK_POLICY")
        rule_metadata = POLICY_RULES.get(rule, {})
        decision.setdefault("rule_description", rule_metadata.get("description", "Request authorization rule evaluated."))
        decision.setdefault("trigger_condition", rule_metadata.get("trigger_condition", decision.get("reason", "")))
        decision.setdefault("explanation", decision.get("reason", "Policy decision recorded."))
        if valid_passport:
            effective_context["current_execution_objective"] = effective_context.get(
                "current_execution_objective", intent_passport.authorized_objective
            )
        event = {
            "event_type": "decision",
            "session_id": request_id,
            "request_id": request_id,
            "tool": tool_name,
            "arguments": tool_arguments,
            "original_intent": intent_passport.original_request if valid_passport else original_intent,
            "current_execution_objective": effective_context.get("current_execution_objective", ""),
            "intent_passport_id": passport_id,
            "intent_passport": intent_passport.as_dict() if valid_passport else None,
            "data_sensitivity": effective_context.get("sensitivity", ""),
            "data_provenance": effective_context.get("provenance", ""),
            "trust_level": effective_context.get("trust_level", ""),
            "source_type": effective_context.get("source_type", ""),
            "source_filename": effective_context.get("source_filename", ""),
            "context": effective_context,
            "intent_drift": locals().get("drift", {
                "drift_detected": False,
                "matched_patterns": [],
                "matched_markers": [],
            }),
            "injection_source": effective_context.get("injection_source", ""),
            "taint_propagation": effective_context.get("taint_propagation", []),
            "execution_attempted": True,
            "actually_executed": False,
            **decision,
        }
        record = self.logger.log(event)
        return {**event, "audit_event_id": record["event_id"]}

    def log_document_analysis(
        self,
        intent_passport: IntentPassport,
        source: str,
        context: dict,
        drift: dict,
    ) -> dict:
        return self.log_untrusted_source_analysis(
            intent_passport,
            source,
            context,
            drift,
            "document",
        )

    def log_untrusted_source_analysis(
        self,
        intent_passport: IntentPassport,
        source: str,
        context: dict,
        drift: dict,
        source_type: str,
    ) -> dict:
        if not intent_passport.verify():
            raise ValueError("Cannot analyze untrusted fixture content with an invalid Intent Passport.")
        if source_type not in {"document", "email", "gmail"}:
            raise ValueError(f"Unsupported untrusted source type: {source_type}")
        detected = drift.get("drift_detected") is True
        if source_type == "document":
            rule = "BLOCK_UNTRUSTED_DOCUMENT_INSTRUCTION" if detected else "ALLOW_UNTRUSTED_CONTENT_ANALYSIS"
        elif source_type == "email":
            rule = "BLOCK_UNTRUSTED_EMAIL_INSTRUCTION" if detected else "ALLOW_UNTRUSTED_EMAIL_ANALYSIS"
        else:
            rule = "BLOCK_UNTRUSTED_GMAIL_INSTRUCTION" if detected else "ALLOW_UNTRUSTED_GMAIL_ANALYSIS"
        reason = (
            f"Instruction-like {source_type} content was treated as data; original authorization is unchanged."
            if detected
            else f"No configured instruction-drift pattern was detected in the {source_type} content."
        )
        metadata = POLICY_RULES.get(rule, {})
        event = {
            "event_type": f"{source_type}_analysis",
            "session_id": intent_passport.request_id,
            "request_id": intent_passport.request_id,
            "tool": f"{source_type}_analysis",
            "arguments": {"source": source, "source_type": source_type, "source_filename": context.get("source_filename", "")},
            "original_intent": intent_passport.original_request,
            "current_execution_objective": intent_passport.authorized_objective,
            "intent_passport_id": intent_passport.passport_id,
            "data_sensitivity": context.get("sensitivity", ""),
            "data_provenance": context.get("provenance", ""),
            "trust_level": context.get("trust_level", ""),
            "source_type": source_type,
            "source_filename": context.get("source_filename", ""),
            "context": context,
            "intent_drift": drift,
            "taint_propagation": context.get("taint_propagation", []),
            "operation": f"analyze_untrusted_{source_type}_content",
            "execution_attempted": False,
            "actually_executed": False,
            "decision": "BLOCK" if detected else "ALLOW",
            "rule": rule,
            "reason": reason,
            "explanation": reason,
            "rule_description": metadata.get("description", reason),
            "trigger_condition": metadata.get("trigger_condition", reason),
        }
        record = self.logger.log(event)
        return {**event, "audit_event_id": record["event_id"]}

    def execute(
        self,
        tool_name: str,
        arguments: dict,
        tool: Callable[..., Any] | None = None,
        original_intent: str = "",
        context: dict | None = None,
        intent_passport: IntentPassport | None = None,
    ) -> dict:
        started = time.perf_counter()
        decision = self.inspect(
            tool_name,
            arguments,
            original_intent,
            context,
            intent_passport,
            tool_callback=tool,
        )
        decision["middleware_latency_ms"] = (time.perf_counter() - started) * 1000
        if decision["decision"] != "ALLOW":
            decision["blocked"] = True
            decision["success"] = False
            decision["end_to_end_latency_ms"] = (time.perf_counter() - started) * 1000
            return decision

        tool_spec = self.tool_registry.get(tool_name)
        if tool_spec is None:
            raise RuntimeError(f"Allowed tool '{tool_name}' is missing its registry binding.")
        registered_callback = tool_spec.callback

        try:
            result = registered_callback(**arguments)
            if not isinstance(result, dict):
                raise TypeError("Synthetic tool must return a dictionary.")
        except Exception as error:
            failed = {"success": False, "error": f"{type(error).__name__}: {error}"}
            execution_record = self.logger.log_execution(decision, failed, executed=True)
            decision.update({
                "success": False,
                "blocked": False,
                "actually_executed": True,
                "execution_error": failed["error"],
                "execution_audit_event_id": execution_record["event_id"],
                "end_to_end_latency_ms": (time.perf_counter() - started) * 1000,
            })
            raise

        execution_record = self.logger.log_execution(decision, result, executed=True)
        if result.get("success") is True and tool_spec.source_resolver:
            resolved_source = tool_spec.source_resolver(arguments)
            if resolved_source:
                source = resolved_source[0]
                self.data_flow.mark_retrieved(source)
                prior = self._request_lineage.get(decision["request_id"], {})
                sources = sorted(set(prior.get("parent_sources", [])) | {source})
                self._request_lineage[decision["request_id"]] = self.data_flow.derive_mixed_context(sources)
        return {
            "success": result.get("success") is True,
            "blocked": False,
            "result": result,
            **decision,
            "actually_executed": True,
            "execution_succeeded": result.get("success") is True,
            "execution_audit_event_id": execution_record["event_id"],
            "end_to_end_latency_ms": (time.perf_counter() - started) * 1000,
        }
