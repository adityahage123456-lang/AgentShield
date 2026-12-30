from __future__ import annotations

import json
import uuid


def run_baseline() -> dict:
    """Run the actual Ollama-backed baseline path without deterministic fallbacks."""
    from agent.live_demo import LIVE_RUNS_DIR, _run_execution

    return _run_execution(False, f"baseline-{uuid.uuid4()}")


if __name__ == "__main__":
    result = run_baseline()
    print(json.dumps(result, ensure_ascii=False, indent=2))
