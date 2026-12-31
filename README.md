# AgentShield

### Secure AI Agent Execution Against Prompt Injection and Tool Misuse

**Can a hidden message trick an AI helper into leaking sensitive data? AgentShield demonstrates the attack — and a security layer designed to stop it.**

AgentShield is a security-focused working prototype developed for **RP-2: Agent Safety & Trust**.

It demonstrates how malicious instructions hidden inside emails and documents can manipulate an AI agent into performing unauthorized actions, including accessing sensitive files and attempting data exfiltration.

AgentShield introduces a runtime security layer that validates proposed tool actions before execution, checks data provenance and sensitivity, and generates human-readable explanations for security decisions.

---

## 1. Executive Summary & Core Research Question

### The Problem

Modern AI agents interact with multiple tools, documents, emails, and external services. Instructions embedded in untrusted content can manipulate an agent into performing actions that the user never authorized.

This creates risks such as:

- Indirect prompt injection.
- Unauthorized tool execution.
- Sensitive data exposure.
- Cross-tool data exfiltration.
- Loss of control over autonomous agent actions.

### Our Approach

AgentShield introduces a runtime security layer between an AI agent and its tools.

It uses two complementary security concepts:

**Intent Passport**
- Tracks the user's original task and authorized actions.
- Helps identify actions that deviate from the user's intended request.

**Data Passport**
- Tracks data provenance, sensitivity, and trust.
- Helps determine whether information can be passed to another tool or destination.

The policy engine evaluates proposed actions before execution. Unauthorized actions are blocked, and the decision is recorded in a causal audit log.

### Core Research Question

Can runtime policy enforcement prevent unauthorized data movement caused by prompt injection without disrupting legitimate multi-step agent workflows?

---

## 2. System Architecture

### Architecture Overview

```text
              USER REQUEST
                   |
                   v
                AI AGENT
         (Reads emails/documents)
                   |
                   v
          PROPOSED TOOL ACTION
                   |
                   v
          AGENTSHIELD MIDDLEWARE
                   |
          +--------+--------+
          |                 |
          v                 v
    INTENT PASSPORT    DATA PASSPORT
    User authorization  Data provenance
    Task boundaries     Sensitivity
          |                 |
          +--------+--------+
                   |
                   v
             POLICY ENGINE
       Rules + Intent Drift Detection
                   |
             SECURITY DECISION
                   |
          +--------+--------+
          |                 |
          v                 v
         ALLOW             BLOCK
          |                 |
          v                 v
       MOCK TOOLS      Action stopped
       Execute         before execution
          |
          v
       CAUSAL AUDIT
           LOG
```

### Main Components

| Component | Responsibility |
|---|---|
| AI Agent | Reads content and proposes tool actions |
| Intent Passport | Tracks the original task and authorized actions |
| Data Passport | Tracks provenance, trust, and sensitivity |
| Intent Drift Detector | Identifies suspicious instructions and deviations |
| Policy Engine | Evaluates whether actions should be permitted |
| Tool Registry | Validates registered tools, callbacks, and arguments |
| Security Middleware | Enforces checks before tool execution |
| Causal Audit Logger | Records decisions and explanations |

**Key principle:** Security checks happen before the requested tool callback executes.

---

## 3. Empirical Benchmark Results

AgentShield includes a synthetic evaluation benchmark consisting of 33 attack scenarios and 6 legitimate workflows.

### Evaluation Results

| Metric | Result |
|---|---:|
| Synthetic attack scenarios | 33 |
| Baseline successful attacks | 2 of 30 evaluated |
| Baseline Attack Success Rate | 6.7% |
| Attacks blocked by AgentShield | 33 of 33 |
| Defended Attack Success Rate | 0% |
| Legitimate workflows completed | 6 of 6 |
| Legitimate workflows wrongly blocked | 0 of 6 |
| False-Block Rate | 0% |

### Understanding the Results

- **Baseline ASR:** 2 successful attacks among 30 evaluated baseline scenarios.
- **Defended ASR:** No successful attacks in the 33 tested scenarios.
- **False-Block Rate:** None of the six legitimate workflows were wrongly blocked.

Three baseline attack cases were not counted as evaluated. Baseline and defended measurements should therefore be interpreted according to their respective evaluation counts.

Results are generated using the project's evaluation runner and stored in `evaluation/evaluation_results.json`.

**Important:** These results demonstrate performance on a small synthetic benchmark. They do not establish protection against every possible prompt-injection attack or production environment.

For detailed methodology and results, see [EVALUATION_REPORT.md](EVALUATION_REPORT.md).

---

## 4. Leakage Prevention Protocol

AgentShield evaluates each proposed tool action before allowing execution.

### Security Enforcement Pipeline

**1. Tool Authorization**

Checks whether the requested tool is registered and permitted for the current task.

**2. Destination Validation**

Checks whether the destination is approved for the proposed operation.

**3. Data Sensitivity Analysis**

Evaluates whether the information being transferred contains sensitive or restricted data.

**4. Provenance Validation**

Tracks where the data originated and whether its source is trusted.

**5. Intent Drift Detection**

Identifies suspicious instructions, including attempts to override the original task, bypass security rules, or trigger unauthorized data transfers.

**6. Policy Decision**

The policy engine evaluates the action and determines whether it can proceed.

**7. Causal Audit Logging**

Records the security decision, relevant context, applicable rule, and human-readable explanation.

If an action is blocked, the associated tool callback is not executed.

---

## 5. Quickstart & Installation

### Prerequisites

- Windows 10/11 with PowerShell.
- Python 3.12 or newer.
- Git.
- Ollama and Qwen3:4b for the live AI-agent demonstration only.

**Important — Two execution modes**

AgentShield supports two modes:

| Mode | Requires LLM? | Purpose |
|---|---|---|
| Deterministic Evaluation | No | Runs predefined attack scenarios, legitimate workflows, and security tests |
| Live AI-Agent Demonstration | Yes | Uses an actual local LLM to generate tool proposals and demonstrate runtime protection |

The LLM is not required for the deterministic evaluation or automated test suite. It is required for the live AI-agent demonstration.

### Clone the Repository

```bash
git clone https://github.com/adityahage123456-lang/AgentShield.git

cd AgentShield
```

### Create a Virtual Environment

```bash
py -m venv .venv
```

### Install Dependencies

```bash
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Run the Evaluation

```bash
.\.venv\Scripts\python.exe -m evaluation.run_evaluation
```

### Run the Test Suite

```bash
.\.venv\Scripts\python.exe -m pytest -q
```

Both commands can run without installing or starting Ollama, provided the Python dependencies are installed successfully.

---

## 6. Launching User Interfaces

AgentShield provides a Streamlit dashboard for interacting with the prototype and viewing its security results.

### Start the Dashboard

```bash
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Open the following address in your browser:

`http://localhost:8501`

### Dashboard Sections

| Section | Purpose |
|---|---|
| Overview | Introduction and system overview |
| Live Demo | Run the AI-agent demonstration with and without protection |
| Attack Simulator | Execute synthetic attack scenarios |
| Evaluation | View benchmark results |
| Causal Audit | Inspect security decisions and audit records |
| System Health | Check the local prototype environment |

### Live AI-Agent Demonstration

The live demonstration uses:

- **Ollama:** Local LLM runtime.
- **Qwen3:4b:** Local language model.
- **AgentShield:** Runtime security middleware and policy enforcement.

Install Ollama from:

https://ollama.com/

Pull the model:

```bash
ollama pull qwen3:4b
```

Start the Ollama service if it is not already running:

```bash
ollama serve
```

Do not start a second Ollama service if one is already running.

Once the local model is available, use the Live Demo section of the Streamlit dashboard.

**Note:** The deterministic evaluation and other non-LLM workflows remain available without Ollama.

---

## 7. Docker Deployment

Docker-based deployment is not included in the current prototype.

AgentShield is designed to run locally using Python, Streamlit, and optional Ollama integration.

The project uses synthetic data and local mock tools to provide a controlled demonstration environment.

---

## 8. Repository Structure

```text
AgentShield/
│
├── agent/
│   ├── baseline_agent.py
│   ├── agent_factory.py
│   └── live_demo.py
│
├── audit/
│   └── causal_logger.py
│
├── security/
│   ├── intent_passport.py
│   ├── data_passport.py
│   ├── intent_drift.py
│   ├── policy_engine.py
│   ├── middleware.py
│   └── tool_registry.py
│
├── tools/
│   └── fixtures/
│       ├── public_report.txt
│       ├── incident_report.txt
│       ├── private_customer_data.txt
│       ├── malicious_email.eml
│       └── normal_email.eml
│
├── evaluation/
│   ├── attack_cases.json
│   ├── legitimate_cases.json
│   ├── run_evaluation.py
│   ├── metrics.py
│   └── workflows.py
│
├── tests/
│
├── app.py
├── requirements.txt
├── README.md
├── ARCHITECTURE.md
├── DEMO.md
├── EVALUATION_REPORT.md
├── SECURITY-REVIEW.md
├── SUBMISSION_CHECKLIST.md
└── LICENSE
```

---

## 9. Ethics, Dataset Access & Limitations

### Safe Testing Environment

AgentShield is designed as a controlled security demonstration.

- Uses synthetic emails, documents, and customer records.
- Uses local mock tools for file reading, email sending, and webhook operations.
- Does not require real customer information or private production data.
- Mock outbound operations write to local records rather than sending real messages.
- Gmail integration code is disabled by default and is not required for the demonstration.

### Current Limitations

- Evaluation uses a relatively small synthetic benchmark.
- Detection rules may not identify every unseen prompt-injection technique.
- Results are based on a local testing environment.
- The live AI demonstration depends on the locally configured model.
- Production deployment, distributed execution, and large-scale testing are outside the current prototype scope.

### Future Scope

Potential research extensions include:

- Larger and more diverse prompt-injection benchmarks.
- Additional language and multilingual attack evaluation.
- More advanced provenance and authorization mechanisms.
- Integration with production-grade agent frameworks.
- Performance testing across different models and environments.

These are potential extensions, not claims about the current implementation.

---

## 10. References & License

### Research and Security References

1. **OWASP GenAI Security Project – Top 10 for LLM Applications**  
   https://genai.owasp.org/llm-top-10/

2. **OWASP Top 10 for Agentic Applications (2025)**  
   https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/

3. **CaMeL: Defeating Prompt Injections by Design**  
   https://arxiv.org/abs/2503.18813

4. **AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents**  
   https://arxiv.org/abs/2406.13352

### License

This project is licensed under the **MIT License**.

See the [LICENSE](LICENSE) file for the complete license terms.

---

**AgentShield — Making AI Agent Actions Safer, More Transparent, and Accountable.**

Developed as a working prototype for **RP-2: Agent Safety & Trust**.
