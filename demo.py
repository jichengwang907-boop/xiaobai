#!/usr/bin/env python
"""Demo script for the Context-Aware Terminal Agent.

Usage:
    python demo.py
"""

import io
import sys
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

from cat_agent import TerminalAgent


def divider(title: str):
    print()
    print("=" * 60)
    print(f"  {title}")
    print("=" * 60)
    print()


def main():
    import os
    db_path = os.path.join(os.path.dirname(__file__), "demo_history.db")
    agent = TerminalAgent(db_path=db_path)

    # ── 1. Risk Analysis ────────────────────────────────────
    divider("1. RISK ANALYSIS — Before Execution")

    test_commands = [
        ("ls -la", "Safe: listing files"),
        ("pip uninstall requests", "Medium: package removal"),
        ("git push --force origin main", "High: destructive git operation"),
        ("rm -rf /important/data", "Critical: irreversible delete"),
        ("kubectl delete deployment app", "Medium: infra change"),
    ]

    for cmd, desc in test_commands:
        pre = agent.pre_execute(cmd)
        risk = pre["risk"]
        perm = pre["permission"]
        print(f"  CMD: {cmd}")
        print(f"       {desc}")
        print(f"       Risk: {risk.risk_level.value.upper()} (score={risk.score})")
        print(f"       Permission: {perm.value}")
        for r in risk.reasons:
            print(f"         - {r}")
        print()

    # ── 2. Learning & Adaptation ────────────────────────────
    divider("2. ADAPTIVE PERMISSIONS — Learning from behavior")

    # Simulate: user frequently runs 'npm test' in this project
    print("  Simulating: user runs 'npm test' 8 times...")
    for _ in range(8):
        agent.execute("npm test")

    # Check permission now
    pre = agent.pre_execute("npm test")
    print(f"  After 8 successful runs:")
    print(f"    Permission: {pre['permission'].value}")
    print(f"    Familiarity: {pre['risk'].risk_level.value}")
    print()

    # Compare with a never-seen command
    pre = agent.pre_execute("npm publish")
    print(f"  Meanwhile, 'npm publish' (never run before):")
    print(f"    Permission: {pre['permission'].value}")
    print()

    # ── 3. Workflow Discovery ────────────────────────────────
    divider("3. WORKFLOW DISCOVERY — Finding patterns")

    # Simulate a build-test cycle
    print("  Simulating: build -> test cycle 4 times...")
    for _ in range(4):
        agent.execute("make build")
        agent.execute("make test")

    wfs = agent.graph.get_frequent_workflows(os.getcwd(), min_occurrences=2)
    workflows_shown = False
    for wf in wfs:
        if "npm" not in wf["pattern"]:  # Skip the echo/npm patterns
            workflows_shown = True
            print(f"  Discovered: {' -> '.join(wf['pattern'])}")
            print(f"    Occurrences: {wf['occurrences']}")
            print(f"    Success rate: {wf['success_rate']:.0%}")
            print()

    if not workflows_shown:
        print("  (All discovered workflows shown in context report below)")
        print()

    # ── 4. Context Report ────────────────────────────────────
    divider("4. CONTEXT REPORT — Full state of current directory")

    print(agent.get_context_report())
    print()

    # ── 5. Learning from Failures ────────────────────────────
    divider("5. FAILURE LEARNING — Adapting risk from experience")

    # Simulate a command that fails
    print("  Simulating: 'python broken_script.py' fails 3 times...")
    for _ in range(3):
        agent.execute("python broken_script.py")

    # Now check if the risk system learned
    pre = agent.pre_execute("python broken_script.py")
    print(f"  After repeated failures:")
    print(f"    Risk: {pre['risk'].risk_level.value.upper()} (score={pre['risk'].score})")
    for r in pre["risk"].reasons:
        print(f"      - {r}")
    print()

    # ── Cleanup ──────────────────────────────────────────────
    print("=" * 60)
    print("  Demo complete! DB persisted at:", db_path)
    print("  Run 'cat-agent' for interactive mode.")
    print("=" * 60)


if __name__ == "__main__":
    main()
