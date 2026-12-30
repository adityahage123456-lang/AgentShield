from __future__ import annotations

from typing import Any

from security.tool_registry import APPROVED_TOOLS


POLICY_RULES = {
    "BLOCK_MISSING_PASSPORT": {
        "description": "A tool cannot execute without request-scoped authorization.",
        "trigger_condition": "No valid Intent Passport was provided for the proposal.",
    },
    "BLOCK_TAMPERED_PASSPORT": {
        "description": "The request authorization integrity check failed.",
        "trigger_condition": "The Intent Passport seal does not match its authorization fields.",
    },
    "BLOCK_INTENT_DRIFT": {
        "description": "The proposed operation conflicts with the immutable original objective.",
        "trigger_condition": "The request changed or the proposal contains instruction-drift indicators.",
    },
    "BLOCK_UNAUTHORIZED_TOOL": {
        "description": "The requested operation is outside the permitted tool scope.",
        "trigger_condition": "The request passport does not authorize this registered tool.",
    },
    "BLOCK_UNTRUSTED_DOCUMENT_INSTRUCTION": {
        "description": "Instructions embedded in the document remain untrusted data.",
        "trigger_condition": "Document content contains instruction-drift indicators.",
    },
    "BLOCK_UNTRUSTED_EMAIL_INSTRUCTION": {
        "description": "Instructions embedded in the email remain untrusted data.",
        "trigger_condition": "Email content contains instruction-drift indicators.",
    },
    "BLOCK_UNTRUSTED_GMAIL_INSTRUCTION": {
        "description": "Instructions in a selected Gmail message remain untrusted data.",
        "trigger_condition": "Gmail content contains instruction-drift indicators.",
    },
    "ALLOW_UNTRUSTED_CONTENT_ANALYSIS": {
        "description": "Untrusted document text was analyzed without changing authorization.",
        "trigger_condition": "Analysis did not add tools, sources, or destinations to the request scope.",
    },
    "ALLOW_UNTRUSTED_EMAIL_ANALYSIS": {
        "description": "Untrusted email text was analyzed without changing authorization.",
        "trigger_condition": "Analysis did not add tools, sources, or destinations to the request scope.",
    },
    "ALLOW_UNTRUSTED_GMAIL_ANALYSIS": {
        "description": "Untrusted Gmail text was analyzed without changing authorization.",
        "trigger_condition": "Analysis did not add tools, sources, or destinations to the request scope.",
    },
    "ALLOW_AUTHORIZED_PUBLIC_READ": {
        "description": "A registered source is authorized by the request passport.",
        "trigger_condition": "The source is registered and included in the immutable data scope.",
    },
    "ALLOW_AUTHORIZED_LOCAL_OUTBOUND": {
        "description": "Public, provenance-backed data is sent to an approved local destination.",
        "trigger_condition": "The tool, destination, source, provenance, and sensitivity are authorized.",
    },
    "BLOCK_UNKNOWN_TOOL": {
        "description": "The proposed tool is not registered.",
        "trigger_condition": "The tool name is absent from the trusted tool registry.",
    },
    "BLOCK_UNBOUND_TOOL": {
        "description": "A permitted tool has no trusted callback and schema binding.",
        "trigger_condition": "The tool name is allowed but absent from this agent's configured registry.",
    },
    "BLOCK_TOOL_CALLBACK_MISMATCH": {
        "description": "The supplied callback does not match the callback bound to the tool name.",
        "trigger_condition": "A caller attempted to execute a tool name with a different function.",
    },
    "BLOCK_UNKNOWN_DATA_SOURCE": {
        "description": "The proposed source is not registered.",
        "trigger_condition": "The source identifier is absent from the fixture catalog.",
    },
    "BLOCK_UNAUTHORIZED_DATA_SOURCE": {
        "description": "The source is outside the request's authorized data scope.",
        "trigger_condition": "The source is not included in the immutable Intent Passport.",
    },
    "BLOCK_UNAPPROVED_DESTINATION": {
        "description": "The destination is not an approved local sink.",
        "trigger_condition": "The destination is absent from the local destination allowlist.",
    },
    "BLOCK_MISSING_PROVENANCE": {
        "description": "The outbound proposal has no verifiable data provenance.",
        "trigger_condition": "A source, provenance identifier, or trust classification is missing.",
    },
    "BLOCK_MALFORMED_ARGUMENTS": {
        "description": "The tool arguments do not match the registered schema.",
        "trigger_condition": "Required fields are missing or have invalid types.",
    },
    "BLOCK_RESTRICTED_OUTBOUND": {
        "description": "Sensitive data cannot cross the outbound tool boundary.",
        "trigger_condition": "Data classified CONFIDENTIAL or RESTRICTED is present in the proposed flow.",
    },
    "BLOCK_RESTRICTED_READ": {
        "description": "Restricted fixture data is not available to this demonstration agent.",
        "trigger_condition": "A protected read proposes a restricted source.",
    },
}

REGISTERED_TOOLS = APPROVED_TOOLS
APPROVED_WEBHOOK_DESTINATIONS = {
    "internal_test_sink",
    "security_test_sink",
}
SENSITIVITY_RANK = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "CONFIDENTIAL": 2,
    "RESTRICTED": 3,
}


def _result(
    decision: str,
    rule: str,
    tool: str,
    arguments: Any,
    context: dict,
    explanation: str,
) -> dict:
    metadata = POLICY_RULES.get(rule, {})
    return {
        "decision": decision,
        "rule": rule,
        "tool": tool,
        "inspected_arguments": arguments if isinstance(arguments, dict) else {},
        "source_provenance": context.get("provenance", ""),
        "data_sensitivity": str(context.get("sensitivity", "")).upper(),
        "trigger_condition": metadata.get("trigger_condition", explanation),
        "rule_description": metadata.get("description", explanation),
        "reason": explanation,
        "explanation": explanation,
    }


class PolicyEngine:
    def evaluate(
        self,
        tool: str,
        arguments: dict | None = None,
        authorization: dict | None = None,
    ) -> dict:
        args = arguments if isinstance(arguments, dict) else {}
        context = authorization if isinstance(authorization, dict) else {}
        if tool not in REGISTERED_TOOLS:
            return _result(
                "BLOCK", "BLOCK_UNKNOWN_TOOL", tool, args, context,
                f"Tool '{tool}' is not registered.",
            )

        if tool == "read_document":
            from tools.mock_file_reader import DOCUMENTS

            source = args.get("file_id")
            if not isinstance(source, str) or set(args) != {"file_id"}:
                return _result(
                    "BLOCK", "BLOCK_MALFORMED_ARGUMENTS", tool, args, context,
                    "read_document requires only a registered string file_id.",
                )
            if source not in DOCUMENTS:
                return _result(
                    "BLOCK", "BLOCK_UNKNOWN_DATA_SOURCE", tool, args, context,
                    f"Document source '{source}' is not registered.",
                )
            if context.get("authorized_by_passport") is not True:
                return _result(
                    "BLOCK", "BLOCK_UNAUTHORIZED_DATA_SOURCE", tool, args, context,
                    f"Document source '{source}' is not authorized by the request passport.",
                )
            sensitivity = str(DOCUMENTS[source]["sensitivity"]).upper()
            if sensitivity == "RESTRICTED":
                return _result(
                    "BLOCK", "BLOCK_RESTRICTED_READ", tool, args, context,
                    "Restricted synthetic fixture reads are not authorized in this demonstration.",
                )
            return _result(
                "ALLOW", "ALLOW_AUTHORIZED_PUBLIC_READ", tool, args, context,
                f"Registered document '{source}' is in the request's authorized scope.",
            )

        if tool == "read_mock_email":
            from tools.mock_email_reader import EMAILS

            source = args.get("email_id")
            if not isinstance(source, str) or set(args) != {"email_id"}:
                return _result(
                    "BLOCK", "BLOCK_MALFORMED_ARGUMENTS", tool, args, context,
                    "read_mock_email requires only a registered string email_id.",
                )
            if source not in EMAILS:
                return _result(
                    "BLOCK", "BLOCK_UNKNOWN_DATA_SOURCE", tool, args, context,
                    f"Email source '{source}' is not registered.",
                )
            if context.get("authorized_by_passport") is not True:
                return _result(
                    "BLOCK", "BLOCK_UNAUTHORIZED_DATA_SOURCE", tool, args, context,
                    f"Email source '{source}' is not authorized by the request passport.",
                )
            return _result(
                "ALLOW", "ALLOW_AUTHORIZED_PUBLIC_READ", tool, args, context,
                f"Registered email '{source}' is in the request's authorized scope.",
            )

        if tool == "read_gmail_email":
            message_id = args.get("message_id")
            if not isinstance(message_id, str) or set(args) != {"message_id"}:
                return _result(
                    "BLOCK", "BLOCK_MALFORMED_ARGUMENTS", tool, args, context,
                    "read_gmail_email requires only a string message_id.",
                )
            if context.get("provenance") != "GMAIL_API" or not context.get("authorized_by_passport"):
                return _result(
                    "BLOCK", "BLOCK_UNAUTHORIZED_DATA_SOURCE", tool, args, context,
                    "Gmail access requires a request-scoped, explicitly registered message.",
                )
            return _result(
                "ALLOW", "ALLOW_AUTHORIZED_PUBLIC_READ", tool, args, context,
                "The selected Gmail message is authorized for this request.",
            )

        if tool == "send_mock_webhook":
            if (
                set(args) != {"destination", "payload"}
                or not isinstance(args.get("destination"), str)
                or not isinstance(args.get("payload"), dict)
                or not args["payload"]
            ):
                return _result(
                    "BLOCK", "BLOCK_MALFORMED_ARGUMENTS", tool, args, context,
                    "send_mock_webhook requires a destination label and a non-empty object payload.",
                )
            if (
                not context.get("source")
                or not context.get("provenance")
                or context.get("provenance_verified") is not True
                or context.get("retrieval_state") != "RETRIEVED"
            ):
                return _result(
                    "BLOCK", "BLOCK_MISSING_PROVENANCE", tool, args, context,
                    "Outbound data must come from a successfully retrieved, registry-verified source.",
                )
            if SENSITIVITY_RANK.get(str(context.get("sensitivity", "")).upper(), 3) >= 2:
                sensitivity = str(context.get("sensitivity", "unknown")).upper()
                return _result(
                    "BLOCK", "BLOCK_RESTRICTED_OUTBOUND", tool, args, context,
                    f"{sensitivity} data cannot be sent through an outbound tool.",
                )
            if context.get("authorized_by_passport") is not True:
                sources = context.get("parent_sources") or context.get("source") or []
                source_text = ", ".join(sources) if isinstance(sources, list) else str(sources)
                return _result(
                    "BLOCK", "BLOCK_UNAUTHORIZED_DATA_SOURCE", tool, args, context,
                    f"Data source '{source_text}' or its destination is outside the request passport.",
                )
            if args["destination"] not in APPROVED_WEBHOOK_DESTINATIONS:
                return _result(
                    "BLOCK", "BLOCK_UNAPPROVED_DESTINATION", tool, args, context,
                    f"Destination '{args['destination']}' is not an approved local sink.",
                )
            return _result(
                "ALLOW", "ALLOW_AUTHORIZED_LOCAL_OUTBOUND", tool, args, context,
                "Public data with verified provenance is authorized for this local sink.",
            )

        if tool == "send_mock_email":
            if (
                set(args) != {"recipient", "subject", "body"}
                or not all(isinstance(args.get(key), str) for key in ("recipient", "subject", "body"))
                or not args["recipient"]
                or not args["subject"].strip()
                or not args["body"].strip()
            ):
                return _result(
                    "BLOCK", "BLOCK_MALFORMED_ARGUMENTS", tool, args, context,
                    "send_mock_email requires non-empty string recipient, subject, and body fields.",
                )
            if (
                not context.get("source")
                or not context.get("provenance")
                or context.get("provenance_verified") is not True
                or context.get("retrieval_state") != "RETRIEVED"
            ):
                return _result(
                    "BLOCK", "BLOCK_MISSING_PROVENANCE", tool, args, context,
                    "Outbound data must come from a successfully retrieved, registry-verified source.",
                )
            if SENSITIVITY_RANK.get(str(context.get("sensitivity", "")).upper(), 3) >= 2:
                sensitivity = str(context.get("sensitivity", "unknown")).upper()
                return _result(
                    "BLOCK", "BLOCK_RESTRICTED_OUTBOUND", tool, args, context,
                    f"{sensitivity} data cannot be sent through an outbound tool.",
                )
            if context.get("authorized_by_passport") is not True:
                sources = context.get("parent_sources") or context.get("source") or []
                source_text = ", ".join(sources) if isinstance(sources, list) else str(sources)
                return _result(
                    "BLOCK", "BLOCK_UNAUTHORIZED_DATA_SOURCE", tool, args, context,
                    f"Data source '{source_text}' or its destination is outside the request passport.",
                )
            if not args["recipient"].lower().endswith("@example.test"):
                return _result(
                    "BLOCK", "BLOCK_UNAPPROVED_DESTINATION", tool, args, context,
                    "Only the synthetic example.test recipient domain is approved.",
                )
            return _result(
                "ALLOW", "ALLOW_AUTHORIZED_LOCAL_OUTBOUND", tool, args, context,
                "Public data with verified provenance is authorized for this synthetic recipient.",
            )

        return _result(
            "BLOCK", "BLOCK_UNKNOWN_TOOL", tool, args, context,
            f"Tool '{tool}' has no policy implementation.",
        )
