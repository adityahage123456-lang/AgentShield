import pytest

from agent.live_demo import TOOL_SCHEMAS
from security.tool_registry import ToolRegistry


def test_model_tools_match_registered_argument_schemas():
    registry = ToolRegistry.default()
    model_tools = {tool.name: tool for tool in TOOL_SCHEMAS}

    assert set(model_tools) <= registry.names
    for name, model_tool in model_tools.items():
        spec = registry.get(name)
        assert spec is not None
        assert set(model_tool.args) == set(spec.schema["properties"])
        assert {
            argument: details["type"]
            for argument, details in model_tool.args.items()
        } == {
            argument: details["type"]
            for argument, details in spec.schema["properties"].items()
        }


def test_tool_schema_cannot_be_mutated_after_registration():
    spec = ToolRegistry.default().get("read_document")
    assert spec is not None

    with pytest.raises(TypeError):
        spec.schema["properties"]["file_id"]["type"] = "object"
