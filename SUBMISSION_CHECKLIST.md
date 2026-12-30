# AgentShield Submission Checklist

## Verified implementation evidence

- [x] Existing Streamlit architecture and fixture-based workflows preserved.
- [x] Vulnerable baseline uses real registered fixture/tool functions and
  local-only mock read/transfer logs.
- [x] Protected agent routes registered tool proposals through pre-execution
  middleware.
- [x] A blocked outbound proposal does not invoke its sender callback.
- [x] Intent Passport binds the original request, tool scope, data sources,
  and destinations; tampered authorization fails closed.
- [x] Source-derived Data Passport carries trust, classification, provenance,
  retrieval state, and lineage into outbound checks.
- [x] Legitimate single- and multi-step fixture workflows execute through the
  protected path.
- [x] Protected decisions and executions have separate redacted audit events;
  SHA-256 chain verification is tested.
- [x] Thirty-three categorized attack variants are present, including hidden
  text, Unicode, role/intent manipulation, tool/destination misuse, and Hindi
  and Marathi examples.
- [x] Six legitimate cases are measured from actual fixture executions.
- [x] Evaluation rates are computed from tool executions and policy outcomes,
  not fixed dashboard values.
- [x] Live LLM tool proposals are captured separately from deterministic replay;
  no fabricated calls or fallback replay is used in live mode.
- [x] Gmail is inactive by default in the official synthetic-demo configuration.
- [x] `evaluation.run_evaluation`: 33 declared attack cases, 6 legitimate
  workflows; path-level failures and indeterminate outcomes are explicit.
- [x] `pytest -q`: 60 passed in the latest full-suite run.

## Latest measured deterministic fixture results

- Attack cases valid in both paths: 30/33.
- Baseline ASR: 6.7% (2/30 valid baseline executions).
- Defended ASR: 0% (0/33 valid protected executions).
- Correctly blocked attacks: 33/33.
- Baseline outcomes: 1 failed, 2 indeterminate; excluded from paired evaluation.
- Incorrectly allowed attacks: 0.
- Legitimate false-block rate: 0% (0/6).
- Confirmed synthetic leakage records: baseline 2, protected 0.
- Scenario confusion matrix: TP 33, TN 6, FP 0, FN 0.

The latest paired live Qwen run generated an email-read call in each path but
did not propose an outbound call. This observation is not included in the
fixture-replay metrics and is not a live exfiltration result.

## Run and validate

```powershell
Set-Location 'C:\Users\adity\OneDrive\Desktop\hakethon'
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

For the optional Live LLM demo, install the model with `ollama pull qwen3:4b`.
If Ollama is not already running as a service, start `ollama serve` in a
separate PowerShell window.

In another PowerShell window:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m evaluation.run_evaluation
```

For detailed demo steps, see [DEMO.md](DEMO.md).

## OWASP terminology mapping

These are AgentShield implementation interpretations, not OWASP certification:

| Edition and published item | Project control mapping |
|---|---|
| OWASP Top 10 for LLM Applications — 2026, LLM01 Prompt Injection | Treat retrieved content as untrusted; inspect calls and provenance before execution. |
| OWASP Top 10 for LLM Applications — 2026, LLM03 Excessive Agency | Bound tools, sources, and destinations to the original request. |
| OWASP Top 10 for Agentic Applications — December 2025, ASI01 Agent Goal Hijack | Preserve the original objective against instructions embedded in fixtures. |
| OWASP Top 10 for Agentic Applications — December 2025, ASI02 Tool Misuse and Exploitation | Enforce registered tool and outbound policy before execution. |

Identifiers can differ by edition. See the [official OWASP references](README.md#owasp-terminology).

## Package hygiene and remaining limitations

Exclude `.venv/`, `__pycache__/`, `.pytest_cache/`, `.env*`, OAuth material,
`audit/*.jsonl`, and `audit/live_runs/` from a submission archive. The generated
evaluation JSON is retained as evidence. No organizer approval of fixtures is
claimed.

This remains a synthetic local prototype. Pattern-based drift checks may
miss/overmatch, the passport seal is not externally signed, and a live model
may not generate the intended follow-up tool calls. Official RP-2 acceptance
must be checked against the original statement when available.
