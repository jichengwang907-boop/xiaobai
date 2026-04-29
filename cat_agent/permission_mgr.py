"""Adaptive permission manager — learns what to auto-approve."""

from .models import RiskAssessment, RiskLevel, PermissionDecision, PermissionContext
from .storage import Storage


class PermissionManager:
    """Decides whether to auto-approve, ask, or deny a command.

    Learns from user behavior: if you've approved a command type 10 times
    in the same directory, it stops asking.
    """

    # Thresholds for auto-approval
    HIGH_CONFIDENCE_THRESHOLD = 0.9   # approval_rate >= this → auto-approve
    FAMILIARITY_THRESHOLD = 5          # times executed in context ≥ this → familiar
    MEDIUM_CONFIDENCE_THRESHOLD = 0.7  # approval_rate ≥ this → auto-approve for LOW risk

    # Commands that are always safe (no permissions needed)
    ALWAYS_SAFE_CATEGORIES = {"listing", "navigation", "file_read", "search", "output"}

    def __init__(self, storage: Storage):
        self.storage = storage

    def decide(
        self, command_text: str, working_directory: str,
        command_category: str, risk: RiskAssessment,
    ) -> PermissionDecision:
        """Make a permission decision for a command.

        Decision logic:
          1. CRITICAL risk → always ASK
          2. Always-safe category + LOW risk → AUTO_APPROVED
          3. High familiarity + high approval history → AUTO_APPROVED
          4. Medium familiarity + LOW risk → AUTO_APPROVED
          5. Otherwise → ASK
        """
        # Get historical stats for this context
        stats = self.storage.get_permission_stats(working_directory, command_category)
        familiarity = stats["total"]
        approval_rate = stats["approval_rate"] if stats["total"] > 0 else 0.0

        context = PermissionContext(
            command_text=command_text,
            working_directory=working_directory,
            command_category=command_category,
            risk_level=risk.risk_level,
            familiarity_score=min(familiarity / self.FAMILIARITY_THRESHOLD, 1.0),
            times_executed_in_context=familiarity,
        )

        # Critical risk — never auto-approve
        if risk.risk_level == RiskLevel.CRITICAL:
            return PermissionDecision.ASK

        # Always-safe categories with low risk
        if command_category in self.ALWAYS_SAFE_CATEGORIES and risk.risk_level == RiskLevel.LOW:
            return PermissionDecision.AUTO_APPROVED

        # High risk — ask unless extreme familiarity
        if risk.risk_level == RiskLevel.HIGH:
            if familiarity >= 20 and approval_rate >= self.HIGH_CONFIDENCE_THRESHOLD:
                return PermissionDecision.AUTO_APPROVED
            return PermissionDecision.ASK

        # Medium risk — auto-approve with high confidence
        if risk.risk_level == RiskLevel.MEDIUM:
            if familiarity >= self.FAMILIARITY_THRESHOLD and approval_rate >= self.HIGH_CONFIDENCE_THRESHOLD:
                return PermissionDecision.AUTO_APPROVED
            if familiarity >= 10 and approval_rate >= self.MEDIUM_CONFIDENCE_THRESHOLD:
                return PermissionDecision.AUTO_APPROVED
            return PermissionDecision.ASK

        # Low risk — auto-approve in familiar contexts
        if risk.risk_level == RiskLevel.LOW:
            if familiarity >= self.FAMILIARITY_THRESHOLD and approval_rate >= self.MEDIUM_CONFIDENCE_THRESHOLD:
                return PermissionDecision.AUTO_APPROVED
            if familiarity >= 2 and approval_rate >= self.HIGH_CONFIDENCE_THRESHOLD:
                return PermissionDecision.AUTO_APPROVED
            return PermissionDecision.AUTO_APPROVED  # Low risk defaults to auto-approve

        return PermissionDecision.ASK

    def record_decision(
        self, command_text: str, working_directory: str,
        command_category: str, decision: PermissionDecision,
        risk_level: RiskLevel,
    ):
        """Record a permission decision to learn from it."""
        self.storage.record_permission_decision(
            command_text=command_text,
            working_directory=working_directory,
            command_category=command_category,
            decision=decision.value,
            risk_level=risk_level.value,
        )

    def get_context_summary(self, working_directory: str) -> dict:
        """Get a summary of permission patterns in a directory."""
        categories = [
            "vcs", "package_manager", "container", "orchestration",
            "build", "test", "file_delete", "remote", "network",
        ]
        summary = {}
        for cat in categories:
            stats = self.storage.get_permission_stats(working_directory, cat)
            if stats["total"] > 0:
                summary[cat] = stats
        return summary
