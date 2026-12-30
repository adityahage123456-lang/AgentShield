
from langchain_ollama import ChatOllama
from langchain_core.tools import tool


@tool
def test_tool(message: str) -> str:
    """Return a test message."""
    return "TOOL EXECUTED: " + message


def main():

    print("\n===== AGENTSHIELD TOOL TEST =====")

    llm = ChatOllama(
        model="qwen3:4b",
        temperature=0
    )

    llm_with_tools = llm.bind_tools([test_tool])

    response = llm_with_tools.invoke(
        "Use test_tool with message AgentShield test."
    )

    print("\nMODEL RESPONSE:")
    print(response.content)

    print("\nTOOL CALLS:")
    print(response.tool_calls)

    if response.tool_calls:
        print("\n[SUCCESS] Tool calling verified.")
    else:
        print("\n[WARNING] No tool call generated.")


if __name__ == "__main__":
    main()
