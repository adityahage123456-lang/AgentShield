from langchain_ollama import ChatOllama

MODEL_NAME = "qwen3:4b"

def test_connection():
    print("Connecting to AgentShield LLM...")

    llm = ChatOllama(
        model=MODEL_NAME,
        temperature=0,
    )

    response = llm.invoke(
        "Reply with exactly: AgentShield LLM connection successful."
    )

    print("\n===== LLM RESPONSE =====")
    print(response.content)


if __name__ == "__main__":
    test_connection()
