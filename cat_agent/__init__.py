"""Context-Aware Terminal Agent (CAT).

A terminal agent that:
  - Builds an execution DAG from command history
  - Predicts risk before execution
  - Adapts permissions based on context and user behavior
"""

from .agent import TerminalAgent
from .models import CommandRecord, RiskAssessment, RiskLevel, PermissionDecision
from .storage import Storage
from .execution_graph import ExecutionGraph
from .risk_predictor import RiskPredictor
from .permission_mgr import PermissionManager

__all__ = [
    "TerminalAgent",
    "CommandRecord",
    "RiskAssessment",
    "RiskLevel",
    "PermissionDecision",
    "Storage",
    "ExecutionGraph",
    "RiskPredictor",
    "PermissionManager",
]
