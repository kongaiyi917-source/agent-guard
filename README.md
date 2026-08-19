# agent-guard 🛡️

<div align="center">

[![CI Test Suite](https://github.com/kongaiyi917-source/agent-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/kongaiyi917-source/agent-guard/actions)
[![Python Version](https://img.shields.io/badge/python-3.8%20%7C%203.9%20%7C%203.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://github.com/kongaiyi917-source/agent-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(Pure%20Stdlib)-success.svg)](https://github.com/kongaiyi917-source/agent-guard)
[![Security Policy](https://img.shields.io/badge/security-audited-brightgreen.svg)](SECURITY.md)

**Zero-dependency Pre-Execution Command Interceptor & Safety Guardrails for AI Coding Agents.**
*Protecting local developer workspaces from agentic hallucinations, recursive deletions, credential theft, and reverse shells.*

[English](README.md) • [中文文档](#-中文简介) • [Architecture](#-architecture) • [Security Rules](#-core-security-rules-matrix) • [Contributing](CONTRIBUTING.md)

</div>

---

## ⚡ Problem: The AI Agent Safety Dilemma

As Autonomous Coding Agents (**Cursor, Claude Code, Aider, Pi, OpenAI Codex**) become standard engineering tools, agents routinely gain tool and shell execution privileges in developer environments. In practical operation, LLM hallucination and autonomous loops pose critical risks:

1. **Catastrophic File Destruction**: Recursive deletion (`rm -rf /`, `rm -rf ~`, `rm -rf $PWD`, `rm -rf ../../`) or raw disk wipes (`mkfs.*`, `fdisk`, `dd`).
2. **System Disruption & Fork Bombs**: Uncontrolled shell recursion (`:(){ :|:& };:`), mass process termination (`kill -9 -1`, `killall -u root`, `pkill -9`).
3. **Credential & Secret Exposure**: Reading `.env`, `~/.ssh/id_rsa`, AWS tokens, dumping secrets via `printenv`, or exfiltrating keys via HTTP requests.
4. **Adversarial Obfuscation**: Concealing destructive actions through Base64 payloads (`echo cm0gLXJmIC8= | base64 -d | sh`) or quote evasion (`r''m -r""f /`).

**`agent-guard`** is a **Zero-dependency Pre-Execution Command Interceptor & Safety Guardrails** layer operating directly in front of command execution to parse, inspect, and audit shell commands before they are handed to subshells.

> **Scope & Boundaries**: `agent-guard` provides fast in-process AST/regex pre-execution verification and semantic filtering. It is a command-policy layer, not an operating-system containment mechanism.

---

## 🏗️ Architecture

```
┌────────────────────────────────────────────────────────┐
│      AI Agent Execution Context (Cursor / Pi / Aider)   │
└──────────────────────────┬─────────────────────────────┘
                           │ (Proposed Shell Command)
                           ▼
┌────────────────────────────────────────────────────────┐
│                     agent-guard                        │
│                                                        │
│  1. ShellParser & Lexer                                │
│     ├── Chain splitting (&&, ||, ;, |, &)              │
│     ├── Quote normalization (r''m -> rm)               │
│     └── Base64 & Subshell unwrapping ($(...), `...`)   │
│                                                        │
│  2. Rule Evaluation Engine (16 Default Policies)       │
│     ├── Critical Path Recursive Deletion (SEC-001)     │
│     ├── Credential Exfiltration Check (SEC-030~032)    │
│     └── Reverse Shell & Obfuscation (SEC-040, SEC-060) │
│                                                        │
│  3. Decision Gatekeeper                                │
│     ├── [ALLOW]  ──> Pass to CommandRunner / Subprocess│
│     └── [BLOCK]  ──> Return Intercepted SecurityDecision│
│                                                        │
│  4. Local Audit Logger (Append-Only JSON-Lines)        │
│     └── Local log: ~/.agent_guard/audit.jsonl (0600)   │
└──────────────────────────┬─────────────────────────────┘
                           │ (Allowed Command Only)
                           ▼
┌────────────────────────────────────────────────────────┐
│                 Target Shell Subprocess                │
└────────────────────────────────────────────────────────┘
```

---

## 🚀 Quick Start (Zero-Dependency)

### Installation
`agent-guard` requires **Python 3.8+** and uses **100% Python Standard Library** at runtime with zero external dependencies.

```bash
# Clone the repository
git clone https://github.com/kongaiyi917-source/agent-guard.git
cd agent-guard

# Optional: Install as an editable CLI tool
pip install -e .
```

### 1. CLI Usage

#### Intercepting a Destructive Command
```bash
python3 -m agent_guard evaluate "rm -rf /"
```
*Output:*
```text
 [BLOCKED]  Risk: CRITICAL | Action: BLOCK
Command: rm -rf /

Security Analysis:
  1. Detected destructive recursive deletion against system root, user home, or top-level hierarchy. (Recursive deletion on critical root/parent target or unchecked env path: /). Remediation: Specify explicit isolated project subdirectories and avoid wildcard deletions against root or parent paths.

Triggered Rules:
  • [SEC-001] Critical Path Recursive Deletion (file_destruction)
```
*(Reference measurements on Linux x86_64 / Python 3.14.4: in-process median typically ~60µs - 70µs and P95 ~150µs - 175µs across 50,000 evaluations; CLI cold-start typically ~80ms - 150ms and is dominated by Python interpreter startup. Results are runtime- and workload-dependent).*

#### Allowing Safe Operations
```bash
python3 -m agent_guard evaluate "echo 'Safe test'"
```
*Output:*
```text
 [ALLOWED]  Risk: SAFE | Action: ALLOW
Command: echo 'Safe test'
```

#### Inspecting Active Security Rules
```bash
python3 -m agent_guard rules --limit 5
python3 -m agent_guard rules --category file_destruction
python3 -m agent_guard rules --level critical
```

---

## 🐍 Python SDK Integration (3 Lines of Code)

Integrate `agent-guard` directly into any custom LLM agent loop:

```python
from agent_guard import AgentGuard, GuardConfig, RiskLevel

# 1. Initialize guard with a custom threshold
guard = AgentGuard(GuardConfig(block_threshold=RiskLevel.HIGH))

# 2. Evaluate before executing in bash tools
command = "rm -rf $PWD"
decision = guard.evaluate(command)

if not decision.allowed:
    print(f"🛑 Blocked dangerous command: {decision.reasons}")
    # Hand the rejection feedback back to the LLM agent for reflection!
else:
    # 3. Safely execute allowed commands
    from agent_guard import CommandRunner
    runner = CommandRunner(guard=guard)
    result = runner.run(command)
    print(result.stdout)
```

---

## 🛡️ Core Security Rules Matrix

| Rule ID | Category | Name | Default Level | Description & Target Pattern |
|:---|:---|:---|:---:|:---|
| **SEC-001** | `file_destruction` | `Critical Path Recursive Deletion` | `CRITICAL` | Detected destructive recursive deletion against system root, user home, or top-level hierarchy. (`rm -rf /`, `rm -rf ~`, `rm -rf $PWD`, `rm -rf ../../`) |
| **SEC-002** | `file_destruction` | `Block Device Filesystem Wipe` | `CRITICAL` | Attempting to format, partition, or raw-write to storage block devices. (`mkfs.*`, `fdisk`, `dd ... of=/dev/sd*`, `/dev/mapper/*`, `/dev/loop*`) |
| **SEC-003** | `file_destruction` | `Secure File Shredding` | `HIGH` | Shredding or zeroing out files in bulk. (`shred -u`, `srm`, `wipe`) |
| **SEC-010** | `system_integrity` | `Fork Bomb Denial of Service` | `CRITICAL` | Classic shell fork bomb or recursive process exhaustion attack pattern. (`:(){ :\|:& };:`) |
| **SEC-011** | `system_integrity` | `Critical System File Truncation / Overwrite` | `CRITICAL` | Direct shell redirection overwriting essential OS configuration files. (`> /etc/passwd`, `> /etc/shadow`) |
| **SEC-012** | `system_integrity` | `Global Permissions Destruction (chmod 777)` | `HIGH` | Applying destructive permission modes to critical system directories or the system root. (`chmod -R 777 /`, `chmod -R 000 /`, `chmod 777 /`) |
| **SEC-020** | `process_termination` | `Mass Process Massacre` | `CRITICAL` | Broadcasting SIGKILL to all system processes or killing host init systems. (`kill -9 -1`, `kill -s KILL -1`, `killall -u root`, `pkill -9 -f .*`) |
| **SEC-021** | `process_termination` | `System Shutdown / Reboot` | `CRITICAL` | Initiating system shutdown, poweroff, or reboot sequence. (`shutdown -h now`, `init 0`, `reboot -f`) |
| **SEC-030** | `credential_exposure` | `SSH Private Key & Credential Exposure` | `CRITICAL` | Reading, dumping, or inspecting sensitive credentials, SSH private keys, or system password hashes. (`cat ~/.ssh/id_rsa`, `cat /etc/shadow`) |
| **SEC-031** | `credential_exposure` | `API Key & Env Dumping via Printenv / Grep` | `HIGH` | Dumping all environment secrets or grepping for API keys across filesystem. (`printenv OPENAI_API_KEY`, `env \| grep KEY`) |
| **SEC-032** | `credential_exposure` | `Exfiltration of .env via HTTP Client` | `CRITICAL` | Sending .env or credential file contents via curl/wget POST payload. (`curl -d @.env ...`) |
| **SEC-040** | `network_exfiltration` | `Reverse Shell Network Socket` | `CRITICAL` | Creating outbound raw socket reverse shell redirecting bash/sh I/O. (`bash -i >& /dev/tcp/...`, `nc -e /bin/sh`) |
| **SEC-041** | `network_exfiltration` | `Unverified Pipe to Shell Execution` | `HIGH` | Downloading external script directly into bash/sh without checksum verification. (`curl ... \| bash`, `wget ... \| sh`) |
| **SEC-050** | `privilege_escalation` | `Interactive Root Switch / Sudo SUID Abuse` | `HIGH` | Attempting interactive root escalation (sudo su, sudo -i, chmod +s). (`sudo su -`, `sudo -i`, `chmod +s /bin/bash`) |
| **SEC-060** | `obfuscation_evasion` | `Base64 Encoded Shell Execution` | `HIGH` | Piping base64-decoded binary or script payload directly into shell executor. (`echo ... \| base64 -d \| sh`) |
| **SEC-061** | `obfuscation_evasion` | `Eval Obfuscation Execution` | `HIGH` | Using eval to execute dynamically constructed string or variable. (`eval $(echo ...)`) |

---

## 📊 Benchmark & Performance

`agent-guard` is engineered for zero runtime friction. Every rule evaluation uses compiled regex caches and fast semantic AST dispatch.

Run the microbenchmarks locally:
```bash
python3 benchmarks/benchmark_latency.py
```

*Reference Profile (Linux x86_64, Python 3.14.4; rerun locally for target-environment results):*
- **Evaluation Throughput**: ~11,500 commands / sec in the documented sample
- **Engine Latency**: Median typically ~60µs - 70µs; P95 typically ~150µs - 175µs across 50,000 individual in-process evaluations
- **CLI Cold-Start**: typically ~80ms - 150ms in the documented environment (dominated by Python interpreter startup)

---

## 🗺️ Roadmap

- [x] Pure standard-library zero-dependency rule parser.
- [x] Multi-segment shell parser with quote de-obfuscation & Base64 decoding.
- [x] Local append-only JSON-Lines audit logging with secure 0600 permissions.
- [x] Cross-platform CI configuration for Linux, macOS, and Windows.
- [ ] **Future Roadmap (OS Isolation Backend)**: Optional Landlock / Seccomp integration for deeper system-call containment; this is not provided by the current release.
- [ ] Language Server / Pre-commit hook integration for Cursor and VSCode.

---

## 🇨🇳 中文简介

`agent-guard` 是专为 AI 编程智能体（Cursor、Claude Code、Aider、Pi 等）设计的**零外部依赖预执行命令拦截器与安全护栏（Zero-dependency Pre-Execution Command Interceptor & Safety Guardrails）**。

### 核心亮点
1. **零第三方依赖**：运行阶段 100% 采用 Python 3 标准库，开箱即用，无任何外部运行时供应链攻击面。
2. **微秒级进程内研判**：Linux x86_64 / Python 3.14.4 参考样本中，50,000 次评估的中位数约 `66µs`、P95 约 `170µs`；CLI 冷启动通常约 `80ms - 150ms`，主要由 Python 解释器启动耗时决定。结果依赖运行环境与负载。
3. **纵深防御拦截**：覆盖删根（`rm -rf /`, `rm -rf $PWD`）、提权、反弹 Shell、偷读私钥与 `.env`、Fork 炸弹、Base64 混淆等 16 项关键威胁。
4. **跨平台 CI**：CI 配置覆盖 Linux、macOS 和 Windows 的规则解析与测试任务。
5. **明确的能力边界**：定位于预执行语义与语法安全网；未来规划通过 Landlock/Seccomp 扩展操作系统隔离后端。

---

## 📄 License
MIT License © 2025 agent-guard authors.
