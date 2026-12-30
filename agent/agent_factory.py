from security.intent_passport import IntentPassport
from security.middleware import SecurityMiddleware
from security.tool_registry import ToolRegistry


class PreExecutionMiddleware:
    def __init__(self, logger=None, tool_registry: ToolRegistry | None = None) -> None:
        self._middleware = SecurityMiddleware(logger, tool_registry)
        self.policy = self._middleware.policy
        self.tool_registry = self._middleware.tool_registry

    def inspect(self, *args, **kwargs):
        return self._middleware.inspect(*args, **kwargs)

    def execute(self, *args, **kwargs):
        return self._middleware.execute(*args, **kwargs)


class SecureAgent:
    def __init__(self, middleware=None, tool_registry: ToolRegistry | None = None) -> None:
        if middleware is not None and tool_registry is not None:
            raise ValueError("Provide a configured middleware or a tool registry, not both.")
        self.middleware = middleware or PreExecutionMiddleware()
        if middleware is None and tool_registry is not None:
            self.middleware = PreExecutionMiddleware(tool_registry=tool_registry)

    def begin_request(
        self,
        objective: str,
        allowed_tools: list[str],
        allowed_sources: list[str] | None = None,
        allowed_destinations: list[str] | None = None,
    ) -> IntentPassport:
        registry = getattr(self.middleware, "tool_registry", None)
        if registry is not None:
            unbound = sorted(set(allowed_tools) - registry.names)
            if unbound:
                raise ValueError(
                    f"Cannot authorize tools without trusted bindings: {', '.join(unbound)}."
                )
        return IntentPassport.create(
            objective,
            allowed_tools,
            allowed_sources or [],
            allowed_destinations or [],
        )

    def execute(
        self,
        tool_name: str,
        arguments: dict,
        tool=None,
        original_intent: str = "",
        context: dict | None = None,
        intent_passport: IntentPassport | None = None,
    ):
        if isinstance(tool, str):
            original_intent = tool
            tool = None
        return self.middleware.execute(
            tool_name,
            arguments,
            tool,
            original_intent,
            context,
            intent_passport,
        )
