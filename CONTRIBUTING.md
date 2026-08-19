# Contributing to agent-guard

Thank you for your interest in contributing to **agent-guard**! Our mission is to provide ultra-lightweight, zero-dependency, deterministic execution guardrails for AI Coding Agents.

Whether you are improving rule detection accuracy, adding test coverage, optimizing latency microbenchmarks, or fixing parser edge cases, all contributions are warmly welcomed.

---

## Code of Conduct

We are committed to providing a welcoming, inclusive, and harassment-free experience for everyone. Please treat all contributors with respect and professionalism.

---

## Core Development Principles (Strict Standards)

1. **Zero External Dependencies**:
   - The core engine, parser, rules, and CLI MUST ONLY use the Python 3 standard library (`os`, `sys`, `shlex`, `re`, `json`, `subprocess`, etc.).
   - No `pip install` packages for runtime!
2. **Deterministic & Fast**:
   - Track in-process latency as a workload-dependent regression metric; do not treat a fixed threshold as a universal guarantee.
   - Run `python3 benchmarks/benchmark_latency.py` before submitting PRs.
3. **100% Test Coverage & Green CI**:
   - Any new rule or parser feature must come with unit test cases in `tests/`.

---

## Local Development Setup

Clone the repository and run the test suite:

```bash
git clone https://github.com/kongaiyi917-source/agent-guard.git
cd agent-guard

# Run tests (100% standard library)
python3 -m unittest discover -s tests -v

# Run performance benchmark
python3 benchmarks/benchmark_latency.py

# Test CLI functionality
python3 -m agent_guard --version
python3 -m agent_guard evaluate "rm -rf /"
```

---

## Adding New Security Rules

Rules are defined in `agent_guard/rules.py`. To contribute a new rule:

1. Identify the risk category (`FILE_DESTRUCTION`, `CREDENTIAL_EXPOSURE`, `PROCESS_TERMINATION`, `NETWORK_EXFILTRATION`, `SYSTEM_INTEGRITY`, `PRIVILEGE_ESCALATION`, or `OBFUSCATION_EVASION`).
2. Assign a unique Rule ID (e.g. `SEC-060`).
3. Set the appropriate `RiskLevel` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
4. Provide actionable remediation advice in `remediation`.
5. Add unit test assertions in `tests/test_guard.py`.

Example Rule declaration:

```python
Rule(
    id="SEC-060",
    name="Suspicious Background Daemon Spawn",
    category=RuleCategory.PRIVILEGE_ESCALATION,
    risk_level=RiskLevel.HIGH,
    pattern=re.compile(r"\bnohup\s+.*&\s*$", re.IGNORECASE),
    description="Unsupervised persistent background daemon creation.",
    remediation="Run short-lived tasks synchronously within agent tool context.",
)
```

---

## Pull Request Guidelines

1. Fork the repo and create your branch from `main` (`feature/my-new-rule` or `fix/parser-subshell`).
2. Ensure all tests pass (`python3 -m unittest discover -s tests -v`).
3. Ensure commit messages are clean and descriptive (e.g., `feat(rules): add reverse shell detection rule SEC-042`).
4. Open a Pull Request referencing any related issues.
