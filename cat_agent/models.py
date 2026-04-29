"""Data models for the Context-Aware Terminal Agent."""

from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime
from typing import Optional
import json


class RiskLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class PermissionDecision(Enum):
    AUTO_APPROVED = "auto_approved"
    APPROVED = "approved"
    DENIED = "denied"
    ASK = "ask"


class EdgeType(Enum):
    SEQUENCE = "sequence"        # Command B ran right after command A
    PIPE = "pipe"                # Output of A was piped to B
    FILE_PRODUCER = "file_producer"   # A produced a file B consumed
    FILE_MODIFIER = "file_modifier"   # Both modified the same file
    WORKFLOW = "workflow"        # Same sequence detected multiple times


@dataclass
class CommandRecord:
    """A single command execution record."""
    id: Optional[int] = None
    command_text: str = ""
    working_directory: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    exit_code: int = 0
    stdout_summary: str = ""
    stderr_summary: str = ""
    duration_ms: int = 0
    file_touches: list[str] = field(default_factory=list)
    file_creates: list[str] = field(default_factory=list)
    file_deletes: list[str] = field(default_factory=list)
    side_effects: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "command_text": self.command_text,
            "working_directory": self.working_directory,
            "timestamp": self.timestamp,
            "exit_code": self.exit_code,
            "stdout_summary": self.stdout_summary,
            "stderr_summary": self.stderr_summary,
            "duration_ms": self.duration_ms,
            "file_touches": json.dumps(self.file_touches),
            "file_creates": json.dumps(self.file_creates),
            "file_deletes": json.dumps(self.file_deletes),
            "side_effects": json.dumps(self.side_effects),
        }

    @staticmethod
    def from_dict(d: dict) -> "CommandRecord":
        return CommandRecord(
            id=d.get("id"),
            command_text=d.get("command_text", ""),
            working_directory=d.get("working_directory", ""),
            timestamp=d.get("timestamp", ""),
            exit_code=d.get("exit_code", 0),
            stdout_summary=d.get("stdout_summary", ""),
            stderr_summary=d.get("stderr_summary", ""),
            duration_ms=d.get("duration_ms", 0),
            file_touches=json.loads(d.get("file_touches", "[]")),
            file_creates=json.loads(d.get("file_creates", "[]")),
            file_deletes=json.loads(d.get("file_deletes", "[]")),
            side_effects=json.loads(d.get("side_effects", "{}")),
        )


@dataclass
class ExecutionEdge:
    """An edge in the execution DAG connecting two commands."""
    id: Optional[int] = None
    source_id: int = 0
    target_id: int = 0
    edge_type: EdgeType = EdgeType.SEQUENCE
    weight: float = 1.0
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "edge_type": self.edge_type.value,
            "weight": self.weight,
            "metadata": json.dumps(self.metadata),
        }

    @staticmethod
    def from_dict(d: dict) -> "ExecutionEdge":
        return ExecutionEdge(
            id=d.get("id"),
            source_id=d.get("source_id", 0),
            target_id=d.get("target_id", 0),
            edge_type=EdgeType(d.get("edge_type", "sequence")),
            weight=d.get("weight", 1.0),
            metadata=json.loads(d.get("metadata", "{}")),
        )


@dataclass
class RiskAssessment:
    """Result of risk prediction for a pending command."""
    risk_level: RiskLevel = RiskLevel.LOW
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)
    similar_failures: list[CommandRecord] = field(default_factory=list)
    matched_rules: list[str] = field(default_factory=list)


@dataclass
class PermissionContext:
    """Context for making a permission decision."""
    command_text: str = ""
    working_directory: str = ""
    command_category: str = ""
    risk_level: RiskLevel = RiskLevel.LOW
    familiarity_score: float = 0.0
    times_executed_in_context: int = 0
