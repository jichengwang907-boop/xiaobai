"""SQLite persistence for command history, execution graph, and risk rules."""

import sqlite3
import os
import re
from typing import Optional
from contextlib import contextmanager

from .models import CommandRecord, ExecutionEdge, EdgeType


DEFAULT_DB_PATH = os.path.expanduser("~/.cat_agent_history.db")


class Storage:
    DEFAULT_DB_PATH = DEFAULT_DB_PATH

    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        self.db_path = db_path
        self._init_db()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self):
        with self._conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS commands (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    command_text TEXT NOT NULL,
                    working_directory TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    exit_code INTEGER DEFAULT 0,
                    stdout_summary TEXT DEFAULT '',
                    stderr_summary TEXT DEFAULT '',
                    duration_ms INTEGER DEFAULT 0,
                    file_touches TEXT DEFAULT '[]',
                    file_creates TEXT DEFAULT '[]',
                    file_deletes TEXT DEFAULT '[]',
                    side_effects TEXT DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS edges (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_id INTEGER NOT NULL,
                    target_id INTEGER NOT NULL,
                    edge_type TEXT NOT NULL DEFAULT 'sequence',
                    weight REAL DEFAULT 1.0,
                    metadata TEXT DEFAULT '{}',
                    FOREIGN KEY (source_id) REFERENCES commands(id) ON DELETE CASCADE,
                    FOREIGN KEY (target_id) REFERENCES commands(id) ON DELETE CASCADE,
                    UNIQUE(source_id, target_id, edge_type)
                );

                CREATE TABLE IF NOT EXISTS risk_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pattern TEXT NOT NULL,
                    risk_level TEXT NOT NULL DEFAULT 'medium',
                    description TEXT DEFAULT '',
                    category TEXT DEFAULT 'learned',
                    hit_count INTEGER DEFAULT 1,
                    last_matched TEXT,
                    learned_from_nodes TEXT DEFAULT '[]'
                );

                CREATE TABLE IF NOT EXISTS permission_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    command_text TEXT NOT NULL,
                    working_directory TEXT NOT NULL,
                    command_category TEXT DEFAULT '',
                    decision TEXT NOT NULL,
                    risk_level TEXT DEFAULT 'low',
                    timestamp TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_commands_wd ON commands(working_directory);
                CREATE INDEX IF NOT EXISTS idx_commands_ts ON commands(timestamp);
                CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(source_id);
                CREATE INDEX IF NOT EXISTS idx_edges_tgt ON edges(target_id);
                CREATE INDEX IF NOT EXISTS idx_risk_rules_pattern ON risk_rules(pattern);
                CREATE INDEX IF NOT EXISTS idx_permission_ctx ON permission_history(working_directory, command_category);
            """)

    # ── Command CRUD ──────────────────────────────────────────

    def insert_command(self, cmd: CommandRecord) -> int:
        d = cmd.to_dict()
        del d["id"]
        columns = ", ".join(d.keys())
        placeholders = ", ".join("?" for _ in d)
        with self._conn() as conn:
            cur = conn.execute(
                f"INSERT INTO commands ({columns}) VALUES ({placeholders})",
                list(d.values()),
            )
            return cur.lastrowid

    def get_command(self, cmd_id: int) -> Optional[CommandRecord]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM commands WHERE id = ?", (cmd_id,)).fetchone()
            return CommandRecord.from_dict(dict(row)) if row else None

    def get_recent_commands(self, limit: int = 20) -> list[CommandRecord]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM commands ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [CommandRecord.from_dict(dict(r)) for r in reversed(rows)]

    def find_similar_commands(
        self, command_text: str, working_directory: str, limit: int = 10
    ) -> list[CommandRecord]:
        """Find commands with similar structure in the same directory."""
        # Extract command base (first word) for matching
        cmd_base = command_text.strip().split()[0] if command_text.strip() else ""
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT * FROM commands
                WHERE working_directory = ?
                  AND command_text LIKE ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (working_directory, f"{cmd_base}%", limit),
            ).fetchall()
            return [CommandRecord.from_dict(dict(r)) for r in rows]

    def get_commands_in_directory(
        self, working_directory: str, limit: int = 50
    ) -> list[CommandRecord]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM commands WHERE working_directory = ? ORDER BY id DESC LIMIT ?",
                (working_directory, limit),
            ).fetchall()
            return [CommandRecord.from_dict(dict(r)) for r in reversed(rows)]

    def get_last_command(self, working_directory: str = "") -> Optional[CommandRecord]:
        with self._conn() as conn:
            if working_directory:
                row = conn.execute(
                    "SELECT * FROM commands WHERE working_directory = ? ORDER BY id DESC LIMIT 1",
                    (working_directory,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM commands ORDER BY id DESC LIMIT 1"
                ).fetchone()
            return CommandRecord.from_dict(dict(row)) if row else None

    # ── Edge CRUD ─────────────────────────────────────────────

    def insert_edge(self, edge: ExecutionEdge) -> int:
        d = edge.to_dict()
        del d["id"]
        columns = ", ".join(d.keys())
        placeholders = ", ".join("?" for _ in d)
        with self._conn() as conn:
            try:
                cur = conn.execute(
                    f"INSERT INTO edges ({columns}) VALUES ({placeholders})",
                    list(d.values()),
                )
                return cur.lastrowid
            except sqlite3.IntegrityError:
                # Duplicate edge, update weight
                conn.execute(
                    """
                    UPDATE edges SET weight = weight + 0.5
                    WHERE source_id = ? AND target_id = ? AND edge_type = ?
                    """,
                    (edge.source_id, edge.target_id, edge.edge_type.value),
                )
                row = conn.execute(
                    "SELECT id FROM edges WHERE source_id = ? AND target_id = ? AND edge_type = ?",
                    (edge.source_id, edge.target_id, edge.edge_type.value),
                ).fetchone()
                return row["id"] if row else -1

    def get_outgoing_edges(self, node_id: int) -> list[ExecutionEdge]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM edges WHERE source_id = ?", (node_id,)
            ).fetchall()
            return [ExecutionEdge.from_dict(dict(r)) for r in rows]

    def get_incoming_edges(self, node_id: int) -> list[ExecutionEdge]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM edges WHERE target_id = ?", (node_id,)
            ).fetchall()
            return [ExecutionEdge.from_dict(dict(r)) for r in rows]

    def find_workflow(self, cmd_sequence: list[str], working_directory: str) -> list[list[CommandRecord]]:
        """Find occurrences of a command sequence pattern in history."""
        if len(cmd_sequence) < 2:
            return []

        with self._conn() as conn:
            # Find consecutive commands matching the sequence pattern
            results = []
            rows = conn.execute(
                """
                SELECT * FROM commands
                WHERE working_directory = ?
                ORDER BY id ASC
                """,
                (working_directory,),
            ).fetchall()

            commands = [CommandRecord.from_dict(dict(r)) for r in rows]
            seq_len = len(cmd_sequence)

            for i in range(len(commands) - seq_len + 1):
                window = commands[i : i + seq_len]
                match = True
                for j, pattern in enumerate(cmd_sequence):
                    if not self._command_matches_pattern(window[j], pattern):
                        match = False
                        break
                if match:
                    results.append(window)

            return results

    @staticmethod
    def _command_matches_pattern(cmd: CommandRecord, pattern: str) -> bool:
        """Check if a command loosely matches a pattern."""
        cmd_base = cmd.command_text.strip().split()[0] if cmd.command_text.strip() else ""
        pattern_base = pattern.strip().split()[0] if pattern.strip() else ""
        return cmd_base == pattern_base

    # ── Risk Rules ────────────────────────────────────────────

    def insert_risk_rule(
        self, pattern: str, risk_level: str, description: str,
        category: str = "learned", learned_from_nodes: list[int] = None,
    ) -> int:
        with self._conn() as conn:
            # Upsert
            existing = conn.execute(
                "SELECT id, hit_count FROM risk_rules WHERE pattern = ?",
                (pattern,),
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE risk_rules SET hit_count = hit_count + 1 WHERE id = ?",
                    (existing["id"],),
                )
                return existing["id"]
            else:
                cur = conn.execute(
                    """
                    INSERT INTO risk_rules (pattern, risk_level, description, category, learned_from_nodes)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        pattern, risk_level, description, category,
                        str(learned_from_nodes or []),
                    ),
                )
                return cur.lastrowid

    def get_risk_rules(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM risk_rules ORDER BY hit_count DESC").fetchall()
            return [dict(r) for r in rows]

    def match_risk_rules(self, command_text: str) -> list[dict]:
        """Find all risk rules that match a command using regex patterns."""
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM risk_rules"
            ).fetchall()
            matched = []
            for row in rows:
                r = dict(row)
                pattern = r["pattern"]
                try:
                    if re.search(pattern, command_text):
                        from datetime import datetime
                        conn.execute(
                            "UPDATE risk_rules SET last_matched = ?, hit_count = hit_count + 1 WHERE id = ?",
                            (datetime.now().isoformat(), r["id"]),
                        )
                        matched.append(r)
                except re.error:
                    # Fallback: literal substring match for non-regex patterns
                    if pattern in command_text or command_text.startswith(pattern.split()[0]):
                        from datetime import datetime
                        conn.execute(
                            "UPDATE risk_rules SET last_matched = ?, hit_count = hit_count + 1 WHERE id = ?",
                            (datetime.now().isoformat(), r["id"]),
                        )
                        matched.append(r)
            return matched

    # ── Permission History ────────────────────────────────────

    def record_permission_decision(
        self, command_text: str, working_directory: str,
        command_category: str, decision: str, risk_level: str,
    ):
        from datetime import datetime
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO permission_history
                (command_text, working_directory, command_category, decision, risk_level, timestamp)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (command_text, working_directory, command_category, decision, risk_level,
                 datetime.now().isoformat()),
            )

    def get_permission_stats(
        self, working_directory: str, command_category: str
    ) -> dict:
        """Get permission decision statistics for a context."""
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) as total,
                    SUM(CASE WHEN decision = 'auto_approved' OR decision = 'approved' THEN 1 ELSE 0 END) as approved,
                    SUM(CASE WHEN decision = 'denied' THEN 1 ELSE 0 END) as denied
                FROM permission_history
                WHERE working_directory = ? AND command_category = ?
                """,
                (working_directory, command_category),
            ).fetchone()
            if row and row["total"] > 0:
                return {
                    "total": row["total"],
                    "approved": row["approved"] or 0,
                    "denied": row["denied"] or 0,
                    "approval_rate": (row["approved"] or 0) / row["total"],
                }
            return {"total": 0, "approved": 0, "denied": 0, "approval_rate": 0.0}
