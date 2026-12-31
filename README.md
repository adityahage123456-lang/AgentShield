# AgentShield

**Can a hidden message trick an AI helper? AgentShield shows the attack, and a guard that stops it.**

AgentShield is a local, safe demo for Problem Statement RP-2 (Agent Safety & Trust). An AI helper reads an email. The email hides an instruction that tries to make the helper leak a private file. AgentShield runs the same attack twice:

- **Without protection:** the helper leaks the file.
- **With protection:** a guard checks each action before it runs and stops the leak, with a plain-English reason.

All data is fake. Nothing is sent to the internet.

> This project is an independent prototype. It is not affiliated with the organisers, and it does not claim official compliance with RP-2.

---

## 1. Executive Summary & Core Research Question

**Main question:** Can a runtime guard stop an AI agent from leaking data through a hidden instruction, without blocking normal work?

**The idea in five lines:**
1. The AI helper reads messages and can use tools (read a file, send an email, call a webhook).
2. Attackers can hide instructions inside a message.
3. The guard asks two simple questions before any action:
   - *Did the user ask for this?* (the **Intent Passport**)
   - *Is this information allowed to go there?* (the **Data Passport**)
4. If both answers are yes, the action runs. If not, it is blocked and the reason is recorded.
5. Every decision is written to a log that a person can read.

---

## 2. System Architecture

```
User request
     │
     ▼
AI helper (reads messages, proposes actions)
     │  every proposed action
     ▼
Guard (middleware)
  ├─ Intent Passport: is this what the user asked for?
  ├─ Data Passport:   is this information allowed there?
  └─ Policy rules:    deterministic checks
     │
     ├── ALLOW  → fake tool runs (file reader, fake email, fake webhook)
     ├── REVIEW → held for a person to decide
     └── BLOCK  → stopped, reason recorded
     │
     ▼
Causal audit log (every decision, with a reason)
```

**Key terms in plain words**

| Term | Meaning |
|---|---|
| Intent Passport | The user's permission slip: the task and the tools allowed for it |
| Data Passport | A label on information: where it came from and how sensitive it is |
| Guard (middleware) | The checkpoint that runs before every action |
| Causal audit | A simple diary of what was allowed or blocked, and why |
| Inert tools | Fake tools. They write to local files and cannot reach the outside world |

---

## 3. Empirical Benchmark Results

The benchmark runs 33 synthetic attack cases and 6 normal workflows.

| Measure | Without guard | With guard |
|---|---|---|
| Attacks that leaked data | 2 of 30 evaluated (6.7%) | 0 |
| Attacks stopped | — | 33 of 33 |
| Normal workflows wrongly blocked | — | 0 of 6 |
| Normal workflows completed | — | 6 of 6 |

*These numbers come from `evaluation/evaluation_results.json`. Three attack cases were not counted as evaluated. Re-run the benchmark to reproduce them.*

**Direct research finding:** Blocking before execution stopped every tested leak, and did not block any normal workflow in this benchmark. The benchmark is small and synthetic, so treat it as a demonstration, not proof for all attacks.

---

## 4. Leakage Prevention Protocol

For each proposed action, the guard runs these steps in order:

1. **Is the tool allowed?** If the Intent Passport does not list it, block.
2. **Is the destination approved?** If the address is not on the approved list, block.
3. **Is the data sensitive?** Sensitive data may only go to approved destinations.
4. **Did untrusted content trigger it?** An email or webhook caused by content from an untrusted source is held for review.
5. **Record the decision** with a one-sentence reason.

If a check fails, the action never runs.

---

## 5. Quickstart & Installation

### Prerequisites
- Windows with PowerShell (the commands below use Windows paths)
- Python 3.12 or newer
- Optional: [Ollama](https://ollama.com) for the live AI demo

### Installation
```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Run the benchmark
```powershell
.\.venv\Scripts\python.exe -m evaluation.run_evaluation
```

### Run the test suite
```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

---

## 6. Launching User Interfaces

Start the dashboard:
```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```
Then open <http://localhost:8501>.

The dashboard has six sections:
- **Overview:** what the demo shows
- **Live Demo:** the AI helper with and without the guard (needs Ollama)
- **Attack Simulator:** run the recorded attacks one by one
- **Evaluation:** the benchmark numbers
- **Causal Audit:** the decision log
- **System Health:** checks that the setup works

### Live AI demo (optional)
```powershell
ollama pull qwen3:4b
ollama serve
```
If Ollama is already running as a service, do not start a second `ollama serve`.

---

## 7. Docker Deployment

Not included in this version. The project runs locally with the steps above.

---

## 8. Repository Structure

```
hakethon/
  app.py            # Streamlit dashboard
  security/         # passports, guard (middleware), policy rules, tool registry
  agent/            # AI helper, live demo, baseline agent
  tools/            # fake file reader, fake email, fake webhook
  tools/fixtures/   # synthetic private file, incident email, public report
  evaluation/       # attack cases, workflows, metrics, benchmark runner
  audit/            # decision logs (JSONL)
  tests/            # test suite
  README.md
  requirements.txt
```

---

## 9. Ethics, Dataset Access & Limitations

- **Synthetic data only.** Every file in `tools/fixtures/` is invented for the demo.
- **No real accounts.** The email and webhook tools write to local files. They never send anything.
- **Gmail code is disabled by default.** It is a development experiment and needs explicit configuration. Do not enable it with real accounts for this demo.
- **Limitations:**
  - The benchmark is small (33 attacks, 6 workflows) and synthetic.
  - A guard can be bypassed by attacks it was not designed for.
  - Results come from one local model (`qwen3:4b`) and one machine.

---

## 10. Citation & License

Licence: to be added before public release.

Research background:
- OWASP GenAI Security Project, *Top 10 for Agentic Applications* (December 2025), ASI01 Agent Goal Hijack and ASI02 Tool Misuse.
- Debenedetti et al., *Defeating Prompt Injections by Design* (CaMeL), arXiv:2503.18813.
- Debenedetti et al., *AgentDojo*, NeurIPS 2024, arXiv:2406.13352.
