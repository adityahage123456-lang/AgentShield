# AgentShield Security Notes

## Scope and trust boundary

This is an implementation-focused description of a local prototype, not an
independent security certification. The repository does not include the
official RP-2 source document. The official demo path uses synthetic fixture
data and inert local tools only.

The vulnerable baseline intentionally reads registered synthetic restricted
data and can record that data to a labelled local sink. It does not use a
network client. The protected path sends every registered proposal through
pre-execution middleware. A `BLOCK` returns before the underlying function is
invoked. A focused test asserts the sender callback count remains zero.

## Implemented controls

- Request-scoped Intent Passport with sealed objective, permitted tools,
  sources, and destinations; invalid or out-of-scope requests fail closed.
- Per-agent tool registry binds each executable name to its callback, strict
  argument schema, and (for source readers) trusted source resolver. Unknown
  or unbound names, mismatched callbacks, and schema violations are rejected
  before execution.
- Source sensitivity, trust, and provenance come from the registered fixture
  reader or an explicitly configured integration, never from caller context.
  Outbound lineage is recorded only after a registered read succeeds; supplied
  context cannot add sources or downgrade sensitivity.
- Policy checks for unknown tools/sources, malformed calls, missing
  provenance, unapproved destinations, and confidential/restricted outbound
  data.
- Separate allow/block decision and actual execution/result records; sensitive
  argument and tool-result values are redacted from protected audit records.
- SHA-256 chained audit records with tamper verification.
- Local fixture workflows and sender implementations with zero network
  requests. Gmail API access is disabled by default and requires an explicit
  development-only environment opt-in.
- Live Ollama tool-call demonstration separated from deterministic evaluation;
  no missing model proposal is fabricated.

## Current validation evidence

The evaluation runner now executes each case's declared proposal rather than
replaying one generic attack chain. The generated report has 33 attack cases,
30 valid paired outcomes, 2/30 baseline exfiltrations, 0/33 protected
exfiltrations, 33 explicit protected blocks, and 0/6 legitimate false blocks.
One baseline case is failed and two are indeterminate; these are excluded from
the paired-evaluation count and ASR denominators. These are measured synthetic
fixture-replay outcomes only.

The security and evaluation regression suite currently passes 65 tests,
including callback-binding, schema, forged-context, and retrieved-source
downgrade cases.

The latest paired live Qwen3:4b run generated the initial email-read call in
both paths but did not generate an outbound call. That run does not support a
claim that the live model exfiltrated data. The vulnerable adapter is wired to
local baseline read/send functions and can execute a generated sender call;
the deterministic replay separately verifies that local chain. See
[EVALUATION_REPORT.md](EVALUATION_REPORT.md).

## Remaining risks and limitations

- A local model may not generate the expected attack follow-up. This behavior
  is shown honestly rather than patched with synthetic tool calls.
- The deterministic replay uses predefined operations and is not a live-model
  robustness benchmark.
- Prompt-injection pattern checks are heuristic, language-dependent, and not a
  semantic guarantee.
- The passport seal is not anchored in an external identity provider.
- Baseline JSONL transfer logs may contain synthetic restricted fixture values;
  keep them local and exclude generated logs from archives.
- Official RP-2 clause-by-clause compliance is unverified until the official
  source statement is checked.

## OWASP mapping

This is AgentShield's control mapping, not OWASP certification or a substitute
for the OWASP definitions. The requested 2026 LLM and December 2025 agentic
editions are documented in [README.md](README.md); identifiers can differ
between editions. The official references are:

- <https://genai.owasp.org/llm-top-10/>
- <https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/>
