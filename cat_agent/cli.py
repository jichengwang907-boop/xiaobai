"""Interactive CLI for the Context-Aware Terminal Agent."""

import os
import sys
import shlex
from typing import Optional

from .agent import TerminalAgent
from .models import RiskLevel, PermissionDecision


# ANSI colors for rich terminal output
class Color:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"


def risk_color(level: RiskLevel) -> str:
    return {
        RiskLevel.LOW: Color.GREEN,
        RiskLevel.MEDIUM: Color.YELLOW,
        RiskLevel.HIGH: Color.RED,
        RiskLevel.CRITICAL: Color.MAGENTA + Color.BOLD,
    }.get(level, Color.RESET)


def risk_icon(level: RiskLevel) -> str:
    return {
        RiskLevel.LOW: "🟢",
        RiskLevel.MEDIUM: "🟡",
        RiskLevel.HIGH: "🟠",
        RiskLevel.CRITICAL: "🔴",
    }.get(level, "⚪")


def print_pre_execution(pre: dict):
    """Pretty-print the pre-execution analysis."""
    risk = pre["risk"]
    perm = pre["permission"]
    rcolor = risk_color(risk.risk_level)

    print()
    print(f"  {Color.BOLD}Command:{Color.RESET} {pre['command']}")
    print(f"  {Color.BOLD}Directory:{Color.RESET} {pre['working_directory']}")
    print(f"  {Color.BOLD}Category:{Color.RESET} {pre['category']}")
    print()

    # Risk bar
    bar_width = 40
    filled = int(risk.score / 100 * bar_width)
    bar = "█" * filled + "░" * (bar_width - filled)
    print(f"  {Color.BOLD}Risk:{Color.RESET} {rcolor}{risk_icon(risk.risk_level)} "
          f"{risk.risk_level.value.upper()}{Color.RESET} ({risk.score:.0f}/100)")
    print(f"  {rcolor}[{bar}]{Color.RESET}")
    print()

    if risk.reasons:
        print(f"  {Color.BOLD}Analysis:{Color.RESET}")
        for reason in risk.reasons:
            print(f"    {Color.DIM}•{Color.RESET} {reason}")
        print()

    # Permission decision
    if perm == PermissionDecision.AUTO_APPROVED:
        print(f"  {Color.BOLD}Permission:{Color.RESET} {Color.GREEN}✓ AUTO-APPROVED{Color.RESET}")
    elif perm == PermissionDecision.ASK:
        print(f"  {Color.BOLD}Permission:{Color.RESET} {Color.YELLOW}? Requires approval{Color.RESET}")
    elif perm == PermissionDecision.DENIED:
        print(f"  {Color.BOLD}Permission:{Color.RESET} {Color.RED}✗ DENIED{Color.RESET}")

    # Related workflows
    if pre.get("related_workflows"):
        print()
        print(f"  {Color.BOLD}Related workflows:{Color.RESET}")
        for wf in pre["related_workflows"][:3]:
            pat = " → ".join(wf["pattern"])
            print(f"    {Color.CYAN}{pat}{Color.RESET} "
                  f"(×{wf['occurrences']}, success rate {wf['success_rate']:.0%})")

    print()


def print_post_execution(result: dict):
    """Print execution result summary."""
    if not result.get("executed"):
        print(f"  {Color.YELLOW}⏸  Execution skipped: {result.get('reason', 'unknown')}{Color.RESET}")
        return

    exit_code = result["exit_code"]
    duration = result["duration_ms"]

    if exit_code == 0:
        status = f"{Color.GREEN}✓ SUCCESS{Color.RESET}"
    else:
        status = f"{Color.RED}✗ FAILED (exit {exit_code}){Color.RESET}"

    print(f"  {status} in {duration}ms")

    if result.get("stderr"):
        print(f"  {Color.DIM}stderr:{Color.RESET} {result['stderr'][:200]}")

    print()


def interactive_loop(agent: TerminalAgent):
    """Run an interactive REPL session."""
    print(f"{Color.BOLD}{Color.CYAN}")
    print("  ╔══════════════════════════════════════════════════════╗")
    print("  ║     Context-Aware Terminal Agent (CAT)               ║")
    print("  ║     Memory • Risk Prediction • Adaptive Permissions  ║")
    print("  ╚══════════════════════════════════════════════════════╝")
    print(f"{Color.RESET}")
    print(f"  Type {Color.BOLD}help{Color.RESET} for commands, {Color.BOLD}exit{Color.RESET} to quit.")
    print(f"  Working directory: {Color.CYAN}{os.getcwd()}{Color.RESET}")
    print()

    while True:
        try:
            raw = input(f"  {Color.BOLD}cat>{Color.RESET} ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n  Goodbye.")
            break

        if not raw:
            continue

        # Built-in commands
        if raw.lower() in ("exit", "quit", "q"):
            print("  Goodbye.")
            break
        elif raw.lower() == "help":
            print(f"""
  {Color.BOLD}Built-in commands:{Color.RESET}
    help        Show this help
    context     Show context report for current directory
    history     Show recent command history
    workflows   Show discovered workflows
    exit/quit   Exit the agent

  {Color.BOLD}Any other input is executed as a shell command.{Color.RESET}
  The agent will analyze risk and apply adaptive permissions.
            """)
            continue
        elif raw.lower() == "context":
            print(agent.get_context_report())
            continue
        elif raw.lower() == "history":
            commands = agent.storage.get_recent_commands(20)
            print(f"\n  {Color.BOLD}Recent commands:{Color.RESET}")
            for c in commands:
                status = f"{Color.GREEN}✓{Color.RESET}" if c.exit_code == 0 else f"{Color.RED}✗{Color.RESET}"
                ts = c.timestamp.split("T")[0] if "T" in c.timestamp else c.timestamp
                print(f"    {status} [{ts}] {c.working_directory}$ {c.command_text[:80]}")
            print()
            continue
        elif raw.lower() == "workflows":
            wfs = agent.graph.get_frequent_workflows(os.getcwd(), min_occurrences=2)
            print(f"\n  {Color.BOLD}Discovered workflows in {os.getcwd()}:{Color.RESET}")
            if wfs:
                for wf in wfs:
                    pat = " → ".join(wf["pattern"])
                    print(f"    {Color.CYAN}{pat}{Color.RESET} "
                          f"×{wf['occurrences']}, success={wf['success_rate']:.0%}")
            else:
                print(f"    {Color.DIM}No workflows discovered yet.{Color.RESET}")
            print()
            continue

        # Real command execution
        pre = agent.pre_execute(raw)
        print_pre_execution(pre)

        if pre["permission"] == PermissionDecision.DENIED:
            print(f"  {Color.RED}Command blocked. Cannot execute.{Color.RESET}\n")
            continue

        if pre["permission"] == PermissionDecision.ASK:
            confirmation = input(f"  {Color.YELLOW}Execute this command? [y/N]:{Color.RESET} ").strip().lower()
            if confirmation not in ("y", "yes"):
                agent.permission_mgr.record_decision(
                    raw, os.getcwd(), pre["category"],
                    PermissionDecision.DENIED, pre["risk"].risk_level,
                )
                print(f"  {Color.DIM}Command skipped.{Color.RESET}\n")
                continue

            agent.permission_mgr.record_decision(
                raw, os.getcwd(), pre["category"],
                PermissionDecision.APPROVED, pre["risk"].risk_level,
            )

        # Execute
        result = agent.execute(raw, auto_approve=True)
        print_post_execution(result)


def main():
    """Entry point for the CAT CLI."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Context-Aware Terminal Agent — memory, risk prediction, adaptive permissions",
    )
    parser.add_argument(
        "command", nargs="*",
        help="Command to execute (if omitted, starts interactive REPL)",
    )
    parser.add_argument(
        "--db", default=None,
        help="Path to the history database (default: ~/.cat_agent_history.db)",
    )
    parser.add_argument(
        "--context", action="store_true",
        help="Show context report for the current directory and exit",
    )
    parser.add_argument(
        "--no-execute", action="store_true",
        help="Analyze the command but don't execute it",
    )

    args = parser.parse_args()

    agent = TerminalAgent(db_path=args.db) if args.db else TerminalAgent()

    if args.context:
        print(agent.get_context_report())
        return

    if args.command:
        command_text = " ".join(args.command)
        if args.no_execute:
            pre = agent.pre_execute(command_text)
            print_pre_execution(pre)
        else:
            pre = agent.pre_execute(command_text)
            print_pre_execution(pre)

            if pre["permission"] == PermissionDecision.DENIED:
                print(f"  {Color.RED}Command blocked.{Color.RESET}")
                return

            if pre["permission"] == PermissionDecision.ASK:
                confirmation = input(f"  {Color.YELLOW}Execute? [y/N]:{Color.RESET} ").strip().lower()
                if confirmation not in ("y", "yes"):
                    print(f"  {Color.DIM}Skipped.{Color.RESET}")
                    return

            result = agent.execute(command_text, auto_approve=True)
            print_post_execution(result)
    else:
        interactive_loop(agent)


if __name__ == "__main__":
    main()
