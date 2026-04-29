# CAT — Context-Aware Terminal Agent

A terminal agent that builds a **memory graph** of shell executions, **predicts risk** before running commands, and **adapts permissions** based on your behavior.

## Key Features

- **Execution DAG** — Every command becomes a node; edges capture sequence, pipe, file dependency, and workflow relationships
- **Risk Prediction** — 20+ built-in regex rules + learned patterns from historical failures
- **Adaptive Permissions** — Auto-approves in familiar contexts, asks when risk is high, blocks critical operations
- **Workflow Discovery** — Detects repeated command sequences (e.g. `build → test` cycles)
- **Failure Learning** — Commands that fail repeatedly get flagged as risky

## Quick Start

```bash
pip install -e .
cat-agent          # interactive REPL
cat-agent --context  # context report
python demo.py       # full demo
```

## Project Structure

```
cat_agent/
├── models.py           # Data models
├── storage.py          # SQLite persistence + regex matching
├── execution_graph.py  # DAG builder + workflow detection
├── risk_predictor.py   # Risk analysis engine
├── permission_mgr.py   # Adaptive permission manager
├── agent.py            # Main orchestrator
└── cli.py              # Interactive CLI
```

## Usage

```python
from cat_agent import TerminalAgent

agent = TerminalAgent()

# Analyze without executing
pre = agent.pre_execute("rm -rf /tmp/data")
print(pre["risk"])   # RiskLevel.CRITICAL, score=80

# Execute with full tracking
result = agent.execute("ls -la")
print(result["exit_code"])

# View learned context
print(agent.get_context_report())
```
