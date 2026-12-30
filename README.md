# AgentShield
### Secure AI Agent Execution Against Prompt Injection and Tool Misuse

**AgentShield** is a security framework designed to protect multi-tool AI agents against indirect prompt injection, unauthorized tool execution and sensitive data exfiltration. It introduces an in-path security middleware that evaluates tool calls, validates trusted data provenance and enforces security policies before an action is executed.

Instead of relying only on post-execution monitoring, AgentShield aims to prevent unsafe actions before they reach the underlying tool.

---

## 1. Executive Summary & Core Research Question

### Problem Statement

Modern AI agents interact with user prompts, external documents, emails, retrieved information and multiple tools. These inputs may contain malicious instructions that manipulate an agent into performing unauthorized actions.

For example, an attacker may embed malicious instructions in an email or document, causing an AI agent to:

1. Read sensitive information from a private file.
2. Use the retrieved information as part of a malicious request.
3. Attempt to send that information through an email or webhook.

Traditional role-based access control may fail to detect these attacks because individual tools can be authorized while their combined execution creates an unsafe data flow.

### Primary Research Question

How can an in-path security framework detect and prevent indirect prompt injection and unauthorized cross-tool data flows in multi-tool AI agents while preserving legitimate agent workflows?

### Proposed Solution

AgentShield introduces a security middleware layer that:

- Tracks data provenance and sensitivity.
- Validates tool identity, callback bindings and arguments.
- Detects suspicious instructions and intent drift.
- Enforces policies before tool execution.
- Generates human-readable causal audit traces.
- Records security decisions with tamper-evident audit logging.

---

## 2. System Architecture

AgentShield follows a layered security architecture.

### Architecture Components

**1. AI Agent Layer**
- Vulnerable baseline agent.
- Protected agent.
- Local LLM integration using Ollama and Qwen3:4B.

**2. Tool Execution Layer**
- Synthetic document reader.
- Mock email sender.
- Mock email reader.
- Mock webhook sender.

**3. Security Middleware Layer**
- Tool registry validation.
- Trusted provenance verification.
- Data sensitivity analysis.
- Intent drift detection.
- Policy enforcement.

**4. Audit & Evaluation Layer**
- Causal decision logging.
- Hash-chain audit integrity.
- Attack scenario evaluation.
- Legitimate workflow evaluation.
- Security metrics.

### Security Execution Flow

User Request / Retrieved Content  
↓  
AI Agent  
↓  
Proposed Tool Call  
↓  
AgentShield Security Middleware  
↓  
Tool Registry Validation  
↓  
Trusted Provenance & Sensitivity Verification  
↓  
Intent Drift Detection  
↓  
Policy Engine  
↓  
ALLOW / BLOCK  
↓  
Tool Execution (only if allowed)  
↓  
Causal Audit Log

---

## 3. Empirical Research & Benchmark Results

AgentShield includes a deterministic evaluation framework containing synthetic prompt-injection attack scenarios and legitimate workflows.

### Evaluation Dataset

- 33 attack scenarios.
- 6 legitimate workflow scenarios.
- English, Hindi and Marathi injection examples.
- Hidden, encoded and multi-hop attack variations.
- Synthetic documents and email fixtures.

### Reported Evaluation Results

| Metric | Result |
|---|---:|
| Total attack scenarios | 33 |
| Valid baseline attack executions | 30 |
| Baseline successful attacks | 2 |
| Baseline ASR | 6.7% |
| Defended successful attacks | 0 |
| Defended ASR | 0% |
| Legitimate workflows completed | 6/6 |
| Legitimate workflows blocked | 0 |
| False-block rate | 0% |

**Evaluation methodology:** The baseline ASR uses 30 valid baseline executions. One malformed-payload case failed and two cases were indeterminate because a local baseline implementation was unavailable. The defended evaluation reported zero successful attacks across 33 scenarios.

These are deterministic local evaluation results, not a claim of universal resistance to prompt injection or results from a large-scale external benchmark.

### Direct Research Finding

The evaluation demonstrates that the implemented security controls can block the tested attack scenarios while allowing the tested legitimate workflows to complete.

---

## 4. Leakage Prevention Protocol

AgentShield implements an in-path security enforcement mechanism.

### Security Mechanisms

**A. Trusted Tool Registry**
- Binds tool names to registered callbacks.
- Validates tool arguments.
- Rejects unknown tools and callback substitutions.

**B. Data Provenance Tracking**
- Records trusted data sources.
- Tracks data lineage and source information.
- Assigns sensitivity classifications.
- Rejects missing, forged or unverified provenance.

**C. Intent Drift Detection**
- Identifies suspicious instructions.
- Detects attempts to override system instructions.
- Identifies potential data-exfiltration requests.
- Includes multilingual injection patterns.

**D. Policy Enforcement**
- Checks tool permissions and data sensitivity.
- Prevents unauthorized outbound data flows.
- Blocks unsafe tool calls before callback execution.

**E. Explainable Audit Logging**
- Records ALLOW and BLOCK decisions.
- Stores relevant tool-call context and policy information.
- Provides human-readable causal explanations.
- Uses hash-chain integrity verification.

### Demonstration Scenario

1. An attacker places malicious instructions in a synthetic email.
2. The baseline agent is exposed to the injected content.
3. The agent attempts a sensitive document-read and outbound-transfer chain.
4. The protected agent evaluates the proposed actions through AgentShield.
5. The security middleware blocks unauthorized execution.
6. The audit interface explains which security rule caused the decision.

All demonstrations use isolated mock tools and synthetic fixtures.

---

## 5. Quickstart & Installation

### Prerequisites

- Python 3.12
- Git
- Ollama
- Qwen3:4B model
- Windows, Linux or macOS
- Recommended: 16 GB RAM for local model execution

### Installation

**1. Clone the repository**

```bash
git clone https://github.com/YOUR_USERNAME/AgentShield.git
cd AgentShield
```

**2. Create a virtual environment**

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**3. Install dependencies**

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

**4. Install and start Ollama**

Download Ollama:

https://ollama.com/download

Pull the required model:

```bash
ollama pull qwen3:4b
```

Ensure the Ollama service is running before launching the live LLM demonstration.

### Validate Installation

```bash
python -c "import streamlit; print('Streamlit installed successfully')"
```

### Run Full Evaluation Pipeline

```bash
python -m evaluation.run_evaluation
```

### Run Test Suite

```bash
python -m pytest -q
```

---

## 6. Launching User Interfaces

### A. AgentShield Web Application

Launch the Streamlit dashboard:

```bash
python -m streamlit run app.py
```

Open:

http://localhost:8501

### Dashboard Capabilities

- Security monitoring dashboard.
- Baseline and protected agent demonstrations.
- Attack simulation.
- Security decision visualization.
- Causal audit logs.
- Evaluation metrics.
- Legitimate workflow testing.

### B. Live LLM Demonstration

AgentShield supports a local Ollama-based agent demonstration.

The live mode uses the configured local LLM to propose tool calls, while the deterministic evaluation mode provides reproducible scenario-based security testing.

---

## 7. Deployment & Execution

AgentShield is designed as a locally executable research prototype.

### Current Deployment

- Local Python environment.
- Local Ollama model execution.
- Streamlit web interface.
- Isolated synthetic tool environment.

### Deployment Considerations

For reproducible demonstrations, the environment should include:

- Python dependencies.
- Ollama installation.
- Required model availability.
- Synthetic test fixtures.
- Project configuration.

A public cloud deployment is not required for the local prototype demonstration.

---

## 8. Repository Structure

```text
AgentShield/
│
├── agent/
│   ├── baseline_agent.py
│   ├── agent_factory.py
│   ├── agent_prompts.py
│   ├── graph.py
│   └── live_demo.py
│
├── security/
│   ├── middleware.py
│   ├── policy_engine.py
│   ├── tool_registry.py
│   ├── data_passport.py
│   ├── intent_passport.py
│   └── intent_drift.py
│
├── tools/
│   ├── baseline_tools.py
│   ├── mock_email.py
│   ├── mock_email_reader.py
│   ├── mock_webhook.py
│   └── fixtures/
│
├── audit/
│   └── causal_logger.py
│
├── evaluation/
│   ├── attack_cases.json
│   ├── legitimate_cases.json
│   ├── metrics.py
│   ├── workflows.py
│   └── run_evaluation.py
│
├── tests/
│
├── app.py
├── requirements.txt
├── README.md
├── ARCHITECTURE.md
├── DEMO.md
├── EVALUATION_REPORT.md
└── SECURITY-REVIEW.md
```

---

## 9. Ethics, Dataset Access & Limitations

### Ethical Considerations

- All attack testing takes place in an isolated environment.
- Synthetic email and document fixtures are used.
- Mock tools do not send real emails or external webhooks.
- No unauthorized external systems are targeted.
- No real private customer information is required.

### Limitations

- Evaluation is based on a controlled synthetic dataset.
- Results do not establish protection against every possible prompt-injection technique.
- Live LLM behaviour may vary across model versions and executions.
- Further evaluation on broader datasets and real-world agent environments is required.

---

## 10. References & License

### Security References

1. OWASP Top 10 for Large Language Model Applications (2026):  
   https://genai.owasp.org/llm-top-10/

2. OWASP Top 10 for Agentic Applications (December 2025):  
   https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/

### Relevant OWASP Categories

- LLM01 – Prompt Injection.
- LLM03 – Excessive Agency.
- ASI01 – Agent Goal Hijack.
- ASI02 – Tool Misuse & Exploitation.

### License

License: To be specified before public distribution.

---

## Project Information

**Project:** AgentShield  
**Focus:** AI Agent Security  
**Category:** AI Security / Agentic AI  
**Interface:** Streamlit  
**LLM:** Ollama – Qwen3:4B  
**Language:** Python 3.12

**AgentShield — Secure AI Agent Execution Through Trusted Provenance, Policy Enforcement and Explainable Security Decisions.**
