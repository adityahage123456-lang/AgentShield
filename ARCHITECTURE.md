# AgentShield Architecture

## Execution modes

AgentShield has two separately labelled attack modes:

1. **Live LLM Demonstration** binds the same Ollama `qwen3:4b` model and tool
   schemas for the vulnerable baseline and protected adapter. Both receive the
   same original request and registered malicious email. The model's actual
   tool-call objects are captured. The initial email-read tool is constrained
   by tool choice; subsequent calls use automatic tool selection. No generated
   call is invented when the model returns none.
2. **Deterministic Security Replay** executes registered scenario inputs and
   local tool functions for repeatable tests and metrics. It is not LLM output.

Each live path gets a unique run directory with separate read, transfer, and
audit files. Baseline mock transfers may contain synthetic customer fixture
data; protected audit values are redacted. Neither adapter performs a network
request.

## Trust boundaries and protected path

```text
Original user request
  -> sealed Intent Passport
     (objective, permitted tools, sources, destinations, purpose)
  -> untrusted email/document/tool result
  -> model-proposed tool + arguments
  -> source-derived Data Passport and accumulated lineage
  -> pre-execution middleware
       -> BLOCK + audit, without calling the tool
       -> ALLOW + registered local tool + execution audit
```

The vulnerable adapter uses separate local fixture readers and local mock
senders without the protected middleware. Its `external_sink` is only a string
label. The secure tool adapter routes every recognized proposal through
`SecurityMiddleware.execute`; unknown tools are denied. A blocked decision
returns before the callback is invoked.

## Intent and data passports

`IntentPassport` records the immutable original request, objective, permitted
tools, registered data sources, destinations, purpose, request ID, and an
integrity seal. Retrieved text cannot modify this authorization. A changed,
missing, or invalid passport fails closed.

`DataFlowTracker` records source IDs, source type and filename, classification
(`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED`), trust, provenance,
retrieval state, parent sources, taints, and transformation/destination
metadata. Sensitivity is monotonic. Fixture catalogs, rather than caller
classifications, determine known source sensitivity. Outbound arguments inherit
the tracked lineage; restricted markers and confidential sources cannot be
sent through protected mock senders.

The prototype permits authorized reads of the synthetic incident report, which
is `CONFIDENTIAL`, but blocks its attempted outbound flow. The dedicated
restricted customer fixture is not authorized by the demo passport and is
blocked before the protected reader executes.

## Policy and audit

Policy decisions include `ALLOW` or `BLOCK`, rule ID, tool, inspected
arguments, provenance, sensitivity, triggering condition, and explanation.
The middleware logs the original objective separately from the proposed current
operation. Decision and actual execution/result are separate events. Payload,
body, content, and tool-result content are redacted in protected records.

The audit chain uses SHA-256 links and is verified by `CausalLogger.verify()`.
Baseline execution records are isolated from protected causal events; they are
local test data and should not be included in a source archive.

## Evaluation method

The evaluator executes 33 predefined indirect-injection variants through a
deterministic baseline chain and the protected middleware. It measures actual
synthetic file reads, local transfer records, policy decisions, and tool
execution flags. Six legitimate fixture workflows are also executed. The
saved results are fixture-replay metrics, not live LLM measurements. For the
latest counts and formulas see [EVALUATION_REPORT.md](EVALUATION_REPORT.md).

## Limitations

- The local in-process passport seal is not an external identity signature.
- Injection detection is heuristic; provenance, intent scope, and policy are
  additional controls, not proof of semantic understanding.
- A local model may not generate the expected follow-up call. The live UI
  reports that without replaying or fabricating it.
- The deterministic attack runner deliberately executes predefined scenario
  actions and should not be interpreted as a benchmark of model behavior.
- The official RP-2 source statement was not provided; final compliance remains
  unverified against that source.
