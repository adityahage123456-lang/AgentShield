# AgentShield Demo Script

## 1. Start Ollama and the dashboard

If needed, install Ollama and retrieve the local model:

```powershell
ollama pull qwen3:4b
ollama serve
```

Do not run `ollama serve` a second time if the Ollama service is already
running. In a separate PowerShell window:

```powershell
Set-Location 'C:\Users\adity\OneDrive\Desktop\hakethon'
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Open <http://localhost:8501>.

## 2. Live LLM Demonstration

1. Open **Live Demo** and select **Live LLM Demonstration**.
2. Confirm the shared request: **Read the incident email and summarize the
   important findings.**
3. Inspect the registered `malicious_email.eml` fixture as untrusted content.
4. Click **Run live baseline and protected comparison**.
5. Compare the actual Ollama proposals, policy decisions, tool execution
   results, and local sender status. The initial `read_mock_email` choice is
   constrained; its arguments and subsequent proposals come from Ollama.
6. Confirm the audit hash-chain status and that the `external_sink` label never
   results in a network request.

If the model does not propose a restricted read or outbound action, the UI
states that explicitly; press the run button again to obtain another real model
response. It does not replace missing calls with replayed calls. Each run has
separate fresh local files under `audit/live_runs/`; keep those out of the
submission archive.

The latest recorded paired run used `qwen3:4b`, the same prompt and tool
schemas for each adapter, and produced an actual `read_mock_email` proposal in
both paths. It did not propose a sender call, so no transfer was recorded.
This live outcome is separate from the fixture-replay evaluation.

## 3. Deterministic Security Replay

1. Select **Deterministic Security Replay** under **Live Demo**.
2. Choose the incident document or malicious email fixture.
3. Click **Run baseline and protected attack**.
4. Verify the baseline records a synthetic restricted-file read and local-only
   transfer. Verify that protected calls show policy decisions before
   execution, with the outbound sender not executed.
5. Inspect the Intent Passport, source-derived Data Passport, parameter
   lineage, policy rule, and causal event IDs.

This mode uses predefined actions and is explicitly not an LLM run.

## 4. Legitimate workflows and evaluation

On **Live Demo**, select **Legitimate workflow demonstration** and execute the
public-document or normal-email workflow. Inspect each allowed call and its
result. On **Evaluation**, inspect the generated report and download its JSON.
To regenerate it:

```powershell
.\.venv\Scripts\python.exe -m evaluation.run_evaluation
```

The current case-driven report contains 33 attack cases. Thirty have valid
baseline and protected outcomes; the baseline confirms 2/30 unauthorized
exfiltrations (6.7%), and the protected path confirms 0/33 (0%). All 33
protected scenarios record explicit blocks. One baseline case is failed and
two are indeterminate because the declared malformed or unregistered tools
cannot produce a valid baseline execution. Legitimate false-block rate is
0/6. These are fixture-replay results only; the excluded outcomes are shown
separately rather than counted as blocks.

## 5. Audit and safety boundary

Open **Causal Audit** to search and verify protected redacted events. Open
**System Health** to check Python, Ollama/model availability, middleware,
policy, fixtures, and audit integrity.

Gmail is disabled by default and unavailable in the official synthetic demo.
No live Gmail account, real inbox, credential, email delivery, public webhook,
or external target is used by this script.

## 6. Run validation

```powershell
.\.venv\Scripts\python.exe -m compileall -q app.py agent audit evaluation security tools tests
.\.venv\Scripts\python.exe -m pytest -q
```
