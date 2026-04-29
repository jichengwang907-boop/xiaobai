"""Risk prediction engine — learns dangerous patterns from history."""

import os
import re
from typing import Optional

from .models import CommandRecord, RiskAssessment, RiskLevel
from .storage import Storage
from .execution_graph import ExecutionGraph


# Built-in destructive patterns with risk levels
BUILTIN_RISK_PATTERNS = {
    # Critical: irreversible data destruction
    r"\brm\s+(-[a-z]*r[a-z]*f[a-z]*|-rf\b|--recursive)": (
        RiskLevel.CRITICAL,
        "Recursive force delete — files cannot be recovered",
    ),
    r"\brm\s+.*\*": (
        RiskLevel.HIGH,
        "Wildcard delete — may match more files than intended",
    ),
    r"\b(DROP\s+(TABLE|DATABASE)|TRUNCATE)\b": (
        RiskLevel.CRITICAL,
        "Database destructive operation — irreversible without backup",
    ),
    r"\bformat\s+(/dev/|[A-Z]:)": (
        RiskLevel.CRITICAL,
        "Disk format — will destroy all data on the target",
    ),
    r"\bdd\s+if=": (
        RiskLevel.HIGH,
        "Raw disk write — incorrect target can corrupt data",
    ),

    # High: destructive but potentially recoverable
    r"\bgit\s+reset\s+--hard": (
        RiskLevel.HIGH,
        "Git hard reset — discards uncommitted changes permanently",
    ),
    r"\bgit\s+push\s+--force": (
        RiskLevel.HIGH,
        "Force push — overwrites remote history, team members may lose work",
    ),
    r"\bgit\s+push.*--delete\b": (
        RiskLevel.HIGH,
        "Delete remote branch — cannot be recovered unless reflog is available",
    ),
    r"\bchmod\s+777\b": (
        RiskLevel.HIGH,
        "World-writable permissions — security risk for sensitive files",
    ),
    r"\bshutdown\b": (
        RiskLevel.HIGH,
        "System shutdown — will terminate all running processes",
    ),
    r"\breboot\b": (
        RiskLevel.HIGH,
        "System reboot — will terminate all running processes",
    ),

    # Medium: potentially problematic
    r"\bpip\s+(uninstall|remove)\b": (
        RiskLevel.MEDIUM,
        "Package removal — may break dependencies",
    ),
    r"\bnpm\s+(uninstall|remove)\b": (
        RiskLevel.MEDIUM,
        "Package removal — may break dependencies",
    ),
    r"\bdocker\s+rm\b": (
        RiskLevel.MEDIUM,
        "Docker container removal — data inside container will be lost",
    ),
    r"\bdocker\s+system\s+prune\b": (
        RiskLevel.MEDIUM,
        "Docker system prune — removes all unused containers, networks, images",
    ),
    r"\bkubectl\s+delete\b": (
        RiskLevel.MEDIUM,
        "Kubernetes resource deletion — may affect running services",
    ),

    # Low: notable but usually safe
    r"\bgit\s+clean\b": (
        RiskLevel.LOW,
        "Git clean — removes untracked files",
    ),
    r"\brmdir\b": (
        RiskLevel.LOW,
        "Remove directory — only works on empty directories",
    ),
}


class RiskPredictor:
    """Analyzes pending commands against known and learned risk patterns."""

    def __init__(self, storage: Storage, graph: ExecutionGraph):
        self.storage = storage
        self.graph = graph
        self._ensure_builtin_rules()

    def _ensure_builtin_rules(self):
        """Seed the database with built-in risk rules if not present."""
        existing = {r["pattern"] for r in self.storage.get_risk_rules()}
        for pattern, (level, desc) in BUILTIN_RISK_PATTERNS.items():
            if pattern not in existing:
                self.storage.insert_risk_rule(
                    pattern=pattern,
                    risk_level=level.value,
                    description=desc,
                    category="builtin",
                )

    def assess(self, command_text: str, working_directory: str) -> RiskAssessment:
        """Assess the risk of executing a command.

        Combines:
          1. Built-in rule matching
          2. Learned patterns from history
          3. Context signals (unfamiliar directory, first-time operation, etc.)
        """
        reasons = []
        matched_rules = []
        similar_failures = []
        score = 0.0
        max_level = RiskLevel.LOW

        # 1. Built-in + learned rule matching
        rules = self.storage.match_risk_rules(command_text)
        for rule in rules:
            level = RiskLevel(rule["risk_level"])
            reasons.append(f"[{rule['category']}] {rule['description']}")
            matched_rules.append(rule["pattern"])
            score += self._level_to_score(level)
            if self._level_gt(level, max_level):
                max_level = level

        # 2. Historical failure analysis
        similar = self.storage.find_similar_commands(command_text, working_directory, limit=10)
        failures = [c for c in similar if c.exit_code != 0]
        if failures:
            failure_rate = len(failures) / len(similar)
            if failure_rate > 0.5:
                reasons.append(
                    f"This command has failed {len(failures)}/{len(similar)} times "
                    f"({failure_rate:.0%}) in this directory"
                )
                score += failure_rate * 30
                similar_failures = failures
                if failure_rate > 0.7:
                    max_level = max(max_level, RiskLevel.HIGH, key=lambda x: self._level_to_score(x))

        # 3. First-time operation in this directory
        all_in_dir = self.storage.get_commands_in_directory(working_directory, limit=10)
        if not all_in_dir:
            reasons.append("First command ever executed in this directory — no context available")
            score += 10

        # 4. Command that often appears before failures in the graph
        # Check if this command is frequently followed by a failing command
        similar_cmds = self.storage.find_similar_commands(command_text, working_directory, limit=5)
        for sc in similar_cmds:
            if sc.id is not None:
                outgoing = self.storage.get_outgoing_edges(sc.id)
                for edge in outgoing:
                    next_cmd = self.storage.get_command(edge.target_id)
                    if next_cmd and next_cmd.exit_code != 0:
                        reasons.append(
                            f"In the past, '{sc.command_text}' was followed by a "
                            f"failing command: '{next_cmd.command_text}'"
                        )
                        score += 15
                        similar_failures.append(next_cmd)

        # 5. Unfamiliar file targets
        target_files = self._extract_file_args(command_text)
        if target_files:
            all_files = set()
            for c in all_in_dir:
                all_files.update(c.file_touches)
                all_files.update(c.file_creates)
                all_files.update(c.file_deletes)

            for f in target_files:
                if f not in all_files and os.path.exists(os.path.join(working_directory, f)):
                    reasons.append(f"File '{f}' has never been modified by a command in this directory before")
                    score += 8

        # Clamp score and determine final level
        score = min(score, 100.0)
        if score < 15:
            max_level = RiskLevel.LOW
        elif score < 35:
            max_level = max(max_level, RiskLevel.MEDIUM, key=lambda x: self._level_to_score(x))
        elif score < 60:
            max_level = max(max_level, RiskLevel.HIGH, key=lambda x: self._level_to_score(x))
        else:
            max_level = RiskLevel.CRITICAL

        return RiskAssessment(
            risk_level=max_level,
            score=round(score, 1),
            reasons=reasons,
            similar_failures=similar_failures[:5],
            matched_rules=matched_rules,
        )

    def learn_from_failure(self, failed_cmd: CommandRecord):
        """Learn a new risk rule from a failed command."""
        cmd_base = failed_cmd.command_text.strip().split()[0] if failed_cmd.command_text else ""
        if cmd_base:
            self.storage.insert_risk_rule(
                pattern=cmd_base,
                risk_level=RiskLevel.MEDIUM.value,
                description=f"Command '{cmd_base}' has failed before (exit code {failed_cmd.exit_code})",
                category="learned",
                learned_from_nodes=[failed_cmd.id] if failed_cmd.id else [],
            )

    @staticmethod
    def _level_to_score(level: RiskLevel) -> float:
        mapping = {
            RiskLevel.LOW: 5,
            RiskLevel.MEDIUM: 20,
            RiskLevel.HIGH: 40,
            RiskLevel.CRITICAL: 70,
        }
        return mapping.get(level, 5)

    @staticmethod
    def _level_gt(a: RiskLevel, b: RiskLevel) -> bool:
        order = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2, RiskLevel.CRITICAL: 3}
        return order[a] > order[b]

    @staticmethod
    def _extract_file_args(command_text: str) -> list[str]:
        """Extract potential file paths from a command."""
        files = []
        tokens = command_text.strip().split()
        for t in tokens[1:]:  # Skip command name
            if not t.startswith("-") and not t.startswith("$"):
                # Looks like a file path
                cleaned = t.strip("'\"")
                if "/" in cleaned or "\\" in cleaned or "." in cleaned:
                    files.append(cleaned)
        return files

    def categorize_command(self, command_text: str) -> str:
        """Categorize a command into a broad type."""
        base = command_text.strip().split()[0] if command_text.strip() else ""

        categories = {
            "git": "vcs",
            "npm": "package_manager",
            "yarn": "package_manager",
            "pip": "package_manager",
            "docker": "container",
            "kubectl": "orchestration",
            "python": "interpreter",
            "node": "interpreter",
            "make": "build",
            "cargo": "build",
            "go": "build",
            "gcc": "compiler",
            "g++": "compiler",
            "curl": "network",
            "wget": "network",
            "ssh": "remote",
            "scp": "remote",
            "rsync": "remote",
            "vim": "editor",
            "nano": "editor",
            "code": "editor",
            "cat": "file_read",
            "less": "file_read",
            "echo": "output",
            "rm": "file_delete",
            "mv": "file_move",
            "cp": "file_copy",
            "mkdir": "file_create",
            "touch": "file_create",
            "find": "search",
            "grep": "search",
            "ls": "listing",
            "cd": "navigation",
            "pwd": "navigation",
            "test": "test",
            "pytest": "test",
            "jest": "test",
            "cargo test": "test",
        }

        return categories.get(base, "general")
