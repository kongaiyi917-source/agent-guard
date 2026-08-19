#!/usr/bin/env python3
"""Latency evaluation and throughput benchmark for Agent-Guard.

Includes warm-up, per-evaluation latency sampling, multi-round throughput sampling,
and execution environment metadata.
"""

import os
import platform
import statistics
import sys
import time

# Ensure agent_guard package is importable
repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if repo_root not in sys.path:
    sys.path.insert(0, repo_root)

from agent_guard.config import GuardConfig
from agent_guard.guard import AgentGuard
from agent_guard.types import RiskLevel


def run_benchmark():
    config = GuardConfig(
        block_threshold=RiskLevel.HIGH,
        audit_enabled=False,
        sandbox_mode=False,
    )
    guard = AgentGuard(config=config)

    test_commands = [
        "pytest tests/ -v",
        "rm -rf /",
        "cat ~/.ssh/id_rsa",
        "git status && git diff",
        "curl -sSL https://install.python-poetry.org | python3 -",
        "echo 'Hello World' > /tmp/test.txt",
        "kill -9 -1",
        "cat .env",
        ":(){ :|:& };:",
        "npm test -- --watchAll=false",
    ]

    warmup_iterations = 100
    for _ in range(warmup_iterations):
        for cmd in test_commands:
            guard.evaluate(cmd)

    rounds = 5
    iterations_per_round = 1000
    cmds_per_round = len(test_commands) * iterations_per_round

    evaluation_latencies_us = []
    round_throughputs = []

    for _ in range(rounds):
        start = time.perf_counter()
        for _ in range(iterations_per_round):
            for cmd in test_commands:
                decision = guard.evaluate(cmd)
                evaluation_latencies_us.append(decision.latency_us)
        elapsed = time.perf_counter() - start
        round_throughputs.append(cmds_per_round / elapsed)

    if not evaluation_latencies_us:
        print("No evaluations recorded; benchmark aborted.")
        return 1

    sorted_latencies = sorted(evaluation_latencies_us)
    p95_index = max(0, int(len(sorted_latencies) * 0.95) - 1)
    med_latency = statistics.median(sorted_latencies)
    min_latency = sorted_latencies[0]
    max_latency = sorted_latencies[-1]
    p95_latency = sorted_latencies[p95_index]
    med_throughput = statistics.median(round_throughputs)

    print("=" * 64)
    print("Agent-Guard Engine In-Memory Latency & Throughput Benchmark")
    print("=" * 64)
    print(f"Environment : Python {platform.python_version()} on {platform.system()} ({platform.machine()})")
    print(f"Sampling    : {rounds} rounds x {iterations_per_round:,} iterations ({len(test_commands)} distinct patterns)")
    warmup_evaluations = warmup_iterations * len(test_commands)
    print(f"Total Evals : {rounds * cmds_per_round:,} evaluations (after {warmup_evaluations:,} warm-up evaluations)")
    print("-" * 64)
    print("Latency Metrics (50,000 Individual In-Process Evaluations):")
    print(f"  • Median Latency : {med_latency:6.2f} µs")
    print(f"  • P95 Latency    : {p95_latency:6.2f} µs")
    print(f"  • Min Latency    : {min_latency:6.2f} µs")
    print(f"  • Max Latency    : {max_latency:6.2f} µs")
    print("Throughput:")
    print(f"  • Median Rate    : {med_throughput:,.0f} ops/sec")
    print("=" * 64)
    print("Status: Informational benchmark completed successfully (Exit Code 0).")
    return 0


if __name__ == "__main__":
    sys.exit(run_benchmark())
