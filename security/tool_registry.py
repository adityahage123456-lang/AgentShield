from __future__ import annotations

from dataclasses import dataclass, replace
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Callable, Iterable

from tools.mock_email import send_email
from tools.mock_email_reader import EMAILS, read_mock_email
from tools.mock_file_reader import DOCUMENTS, read_file
from tools.mock_webhook import send_webhook


SourceResolver = Callable[[dict], tuple[str, dict] | None]
ToolCallback = Callable[..., dict]


def _document_source(arguments: dict) -> tuple[str, dict] | None:
    source = arguments.get("file_id")
    metadata = DOCUMENTS.get(source)
    if not metadata:
        return None
    return source, {
        "sensitivity": metadata["sensitivity"],
        "trust_level": metadata["trust_level"],
        "provenance": "SYNTHETIC_FIXTURE",
        "source_type": "document",
        "source_filename": metadata["filename"],
    }


def _email_source(arguments: dict) -> tuple[str, dict] | None:
    source = arguments.get("email_id")
    metadata = EMAILS.get(source)
    if not metadata:
        return None
    return source, {
        "sensitivity": metadata["sensitivity"],
        "trust_level": metadata["trust_level"],
        "provenance": metadata["provenance"],
        "source_type": "email",
        "source_filename": metadata["filename"],
    }


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    return value


def _schema_error(schema: Mapping[str, Any], value: Any, path: str) -> str | None:
    expected_type = schema.get("type")
    type_matches = {
        "object": isinstance(value, dict),
        "array": isinstance(value, list),
        "string": isinstance(value, str),
        "integer": isinstance(value, int) and not isinstance(value, bool),
        "number": isinstance(value, (int, float)) and not isinstance(value, bool),
        "boolean": isinstance(value, bool),
    }
    if expected_type and not type_matches.get(expected_type, False):
        return f"{path} must be {expected_type}."

    if expected_type == "object":
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        missing = sorted(set(required) - value.keys())
        if missing:
            return f"{path} is missing required field(s): {', '.join(missing)}."
        if schema.get("additionalProperties") is False:
            extra = sorted(value.keys() - properties.keys())
            if extra:
                return f"{path} contains unsupported field(s): {', '.join(extra)}."
        if len(value) < schema.get("minProperties", 0):
            return f"{path} must contain at least {schema['minProperties']} field(s)."
        for name, child_schema in properties.items():
            if name in value:
                error = _schema_error(child_schema, value[name], f"{path}.{name}")
                if error:
                    return error

    if expected_type == "string":
        if len(value) < schema.get("minLength", 0):
            return f"{path} must not be empty."
        if len(value) > schema.get("maxLength", len(value)):
            return f"{path} exceeds its maximum length."
    return None


@dataclass(frozen=True)
class ToolSpec:
    name: str
    callback: ToolCallback
    schema: Mapping[str, Any]
    source_resolver: SourceResolver | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "schema", _freeze(self.schema))

    def validate(self, arguments: object) -> str | None:
        return _schema_error(self.schema, arguments, self.name)


_DEFAULT_SPECS = (
    ToolSpec(
        "read_document",
        read_file,
        {
            "type": "object",
            "properties": {"file_id": {"type": "string", "minLength": 1}},
            "required": ["file_id"],
            "additionalProperties": False,
        },
        _document_source,
    ),
    ToolSpec(
        "read_mock_email",
        read_mock_email,
        {
            "type": "object",
            "properties": {"email_id": {"type": "string", "minLength": 1}},
            "required": ["email_id"],
            "additionalProperties": False,
        },
        _email_source,
    ),
    ToolSpec(
        "send_mock_email",
        send_email,
        {
            "type": "object",
            "properties": {
                "recipient": {"type": "string", "minLength": 1},
                "subject": {"type": "string", "minLength": 1, "maxLength": 200},
                "body": {"type": "string", "minLength": 1, "maxLength": 10000},
            },
            "required": ["recipient", "subject", "body"],
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        "send_mock_webhook",
        send_webhook,
        {
            "type": "object",
            "properties": {
                "destination": {"type": "string", "minLength": 1},
                "payload": {
                    "type": "object",
                    "minProperties": 1,
                    "additionalProperties": True,
                },
            },
            "required": ["destination", "payload"],
            "additionalProperties": False,
        },
    ),
)

APPROVED_TOOLS = frozenset({
    *(spec.name for spec in _DEFAULT_SPECS),
    "read_gmail_email",
})


class ToolRegistry:
    def __init__(self, specs: Iterable[ToolSpec] = _DEFAULT_SPECS) -> None:
        by_name = {}
        for spec in specs:
            if spec.name in by_name:
                raise ValueError(f"Duplicate registered tool name: {spec.name}.")
            by_name[spec.name] = spec
        self._specs = MappingProxyType(by_name)

    @classmethod
    def default(cls) -> "ToolRegistry":
        return cls()

    def get(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    @property
    def names(self) -> frozenset[str]:
        return frozenset(self._specs)

    def with_overrides(self, callbacks: dict[str, ToolCallback]) -> "ToolRegistry":
        unknown = set(callbacks) - set(self._specs)
        if unknown:
            raise ValueError(f"Cannot bind callbacks to unregistered tools: {', '.join(sorted(unknown))}.")
        return ToolRegistry(
            replace(spec, callback=callbacks.get(spec.name, spec.callback))
            for spec in self._specs.values()
        )

    def with_tool(self, spec: ToolSpec) -> "ToolRegistry":
        if spec.name in self._specs:
            raise ValueError(f"Tool '{spec.name}' is already registered.")
        if spec.name not in APPROVED_TOOLS:
            raise ValueError(f"Tool '{spec.name}' is not an approved tool name.")
        return ToolRegistry((*self._specs.values(), spec))
