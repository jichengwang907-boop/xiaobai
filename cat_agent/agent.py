"""Main orchestrator for the Context-Aware Terminal Agent."""

import os
import re
import subprocess
import time
from typing import Optional

from .models import CommandRecord, RiskAssessment, PermissionDecision
from .storage import Storage
from .execution_graph import ExecutionGraph
from .risk_predictor import RiskPredictor
from .permission_mgr import PermissionManager


class TerminalAgent:
    """Context-aware terminal agent that learns from execution history.

    Usage:
        agent = TerminalAgent()
        agent.pre_execute("rm -rf /tmp/old_data")
        # → RiskAssessment with reasons
        # → PermissionDecision (AUTO_APPROVED / ASK / DENIED)
        result = agent.execute("ls -la")
        agent.post_execute(result)
    """

    def __init__(self, db_path: str = Storage.DEFAULT_DB_PATH):
        self.storage = Storage(db_path)
        self.graph = ExecutionGraph(self.storage)
        self.risk_predictor = RiskPredictor(self.storage, self.graph)
        self.permission_mgr = PermissionManager(self.storage)

    def pre_execute(self, command_text: str) -> dict:
        """Analyze a command before execution.

        Returns a dict with risk assessment and permission decision,
        to be presented to the user.
        """
        working_directory = os.getcwd()
        command_category = self.risk_predictor.categorize_command(command_text)

        # Risk assessment
        risk = self.risk_predictor.assess(command_text, working_directory)

        # Permission decision
        decision = self.permission_mgr.decide(
            command_text, working_directory, command_category, risk,
        )

        # Find similar past commands for context
        similar = self.storage.find_similar_commands(command_text, working_directory, limit=5)

        # Find workflows this command participates in
        command_base = command_text.strip().split()[0] if command_text.strip() else ""
        history = self.storage.get_commands_in_directory(working_directory, limit=50)
        related_workflows = []
        for wf in self.graph.get_frequent_workflows(working_directory, min_occurrences=3):
            if command_base in wf["pattern"]:
                related_workflows.append(wf)

        return {
            "command": command_text,
            "working_directory": working_directory,
            "category": command_category,
            "risk": risk,
            "permission": decision,
            "similar_past_commands": similar,
            "related_workflows": related_workflows,
        }

    def post_execute(
        self, command_text: str, exit_code: int,
        stdout: str = "", stderr: str = "",
        duration_ms: int = 0,
    ) -> CommandRecord:
        """Record a command execution after it completes."""
        working_directory = os.getcwd()

        # Extract file touches from command
        file_touches, file_creates, file_deletes = self._infer_file_effects(
            command_text, working_directory
        )

        # Summarize output
        stdout_summary = self._summarize(stdout, 200)
        stderr_summary = self._summarize(stderr, 200)

        cmd = CommandRecord(
            command_text=command_text,
            working_directory=working_directory,
            exit_code=exit_code,
            stdout_summary=stdout_summary,
            stderr_summary=stderr_summary,
            duration_ms=duration_ms,
            file_touches=file_touches,
            file_creates=file_creates,
            file_deletes=file_deletes,
            side_effects=self._detect_side_effects(command_text, exit_code, stdout, stderr),
        )

        cmd.id = self.storage.insert_command(cmd)

        # Build graph edges
        self.graph.build_edges(cmd)

        # Learn from failures
        if exit_code != 0:
            self.risk_predictor.learn_from_failure(cmd)

        return cmd

    def execute(self, command_text: str, auto_approve: bool = True) -> dict:
        """Full execute flow: pre-check → run → post-record.

        If auto_approve is False and permission is ASK, returns the
        pre-execution result without running.
        """
        pre = self.pre_execute(command_text)

        if pre["permission"] == PermissionDecision.DENIED:
            return {**pre, "executed": False, "reason": "Permission denied"}

        if pre["permission"] == PermissionDecision.ASK and not auto_approve:
            return {**pre, "executed": False, "reason": "Requires user approval"}

        # Execute
        start = time.time()
        try:
            result = subprocess.run(
                command_text,
                shell=True,
                capture_output=True,
                text=True,
                cwd=os.getcwd(),
                timeout=300,
            )
            exit_code = result.returncode
            stdout = result.stdout
            stderr = result.stderr
        except subprocess.TimeoutExpired:
            exit_code = -1
            stdout = ""
            stderr = "Command timed out after 300s"
        except Exception as e:
            exit_code = -1
            stdout = ""
            stderr = str(e)

        duration_ms = int((time.time() - start) * 1000)

        cmd = self.post_execute(
            command_text, exit_code, stdout, stderr, duration_ms,
        )

        # Record permission decision
        if pre["permission"] in (PermissionDecision.AUTO_APPROVED, PermissionDecision.ASK):
            decision = pre["permission"] if pre["permission"] == PermissionDecision.AUTO_APPROVED else PermissionDecision.APPROVED
            self.permission_mgr.record_decision(
                command_text, os.getcwd(), pre["category"],
                decision, pre["risk"].risk_level,
            )

        return {
            **pre,
            "executed": True,
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "duration_ms": duration_ms,
            "command_id": cmd.id,
        }

    def get_context_report(self) -> str:
        """Generate a human-readable context report for the current directory."""
        wd = os.getcwd()
        commands = self.storage.get_commands_in_directory(wd, limit=20)
        workflows = self.graph.get_frequent_workflows(wd, min_occurrences=2)
        permissions = self.permission_mgr.get_context_summary(wd)

        lines = [
            "=" * 60,
            f" Context Report: {wd}",
            "=" * 60,
            "",
            f"  Commands in history: {len(commands)}",
            "",
            "  Recent commands:",
        ]

        for c in commands[-10:]:
            status = "OK" if c.exit_code == 0 else f"FAIL({c.exit_code})"
            lines.append(f"    [{status}] {c.command_text[:70]}")

        if workflows:
            lines.append("")
            lines.append("  Discovered workflows:")
            for wf in workflows[:5]:
                pat = " → ".join(wf["pattern"])
                sr = wf["success_rate"]
                lines.append(f"    {pat}  (×{wf['occurrences']}, success={sr:.0%})")

        if permissions:
            lines.append("")
            lines.append("  Permission patterns:")
            for cat, stats in permissions.items():
                lines.append(
                    f"    {cat}: {stats['approved']}/{stats['total']} approved "
                    f"({stats['approval_rate']:.0%})"
                )

        return "\n".join(lines)

    def _infer_file_effects(
        self, command_text: str, working_directory: str
    ) -> tuple[list[str], list[str], list[str]]:
        """Infer which files a command touched/created/deleted from its text."""
        touches = []
        creates = []
        deletes = []

        tokens = command_text.strip().split()
        file_tokens = [t.strip("'\"") for t in tokens[1:]
                       if not t.startswith("-") and not t.startswith("$")]

        base = tokens[0] if tokens else ""

        if base == "rm":
            deletes = file_tokens
        elif base in ("touch", "mkdir"):
            creates = file_tokens
        elif base in ("echo", "cat", "grep", "sed", "awk"):
            # These may create/modify via redirect; parse for >
            if ">" in command_text:
                parts = command_text.split(">")
                if len(parts) > 1:
                    fname = parts[-1].strip().split()[0]
                    creates = [fname]
            touches = [f for f in file_tokens if os.path.exists(os.path.join(working_directory, f))]
        elif base in ("cp", "mv"):
            if len(file_tokens) >= 2:
                creates = [file_tokens[-1]]
        elif base == "git":
            touches = [
                f for f in file_tokens
                if f != "add" and f != "commit" and f != "push" and f != "pull"
            ]

        return touches, creates, deletes

    @staticmethod
    def _summarize(text: str, max_len: int) -> str:
        text = text.strip()
        if len(text) <= max_len:
            return text
        return text[:max_len] + "..."

    @staticmethod
    def _detect_side_effects(
        command_text: str, exit_code: int, stdout: str, stderr: str
    ) -> dict:
        effects = {}
        base = command_text.strip().split()[0] if command_text.strip() else ""

        if base == "pip" and "install" in command_text:
            # Detect what was installed
            match = re.search(r"Successfully installed (.+)", stdout)
            if match:
                effects["installed_packages"] = match.group(1).split()

        if base == "npm" and "install" in command_text:
            if exit_code == 0:
                effects["npm_install"] = "success"

        if base == "docker" and "build" in command_text:
            match = re.search(r"Successfully tagged (\S+)", stdout)
            if match:
                effects["docker_image"] = match.group(1)

        if base == "git":
            if "commit" in command_text:
                effects["git_commit"] = True
            if "push" in command_text:
                effects["git_push"] = True

        return effects
