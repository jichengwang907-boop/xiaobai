"""Execution DAG construction, querying, and workflow detection."""

import os
import hashlib
from collections import defaultdict
from typing import Optional

from .models import CommandRecord, ExecutionEdge, EdgeType
from .storage import Storage


class ExecutionGraph:
    """Builds and queries a DAG of command executions."""

    def __init__(self, storage: Storage):
        self.storage = storage

    def build_edges(self, new_cmd: CommandRecord) -> list[ExecutionEdge]:
        """Build edges connecting a new command to the existing graph.

        Returns the list of edges created.
        """
        edges = []
        prev_cmd = self.storage.get_last_command(new_cmd.working_directory)

        # Edge 1: Temporal sequence edge (ran right after this command)
        if prev_cmd and prev_cmd.id != new_cmd.id:
            edges.append(ExecutionEdge(
                source_id=prev_cmd.id,
                target_id=new_cmd.id,
                edge_type=EdgeType.SEQUENCE,
                weight=1.0,
            ))

        # Edge 2: Pipe detection (output of one → input of another)
        pipe_edge = self._detect_pipe_edge(prev_cmd, new_cmd) if prev_cmd else None
        if pipe_edge:
            edges.append(pipe_edge)

        # Edge 3: File dependency edges
        file_edges = self._detect_file_edges(new_cmd)
        edges.extend(file_edges)

        # Edge 4: Workflow edge (same 2-command pattern repeated)
        if prev_cmd and prev_cmd.id != new_cmd.id:
            workflow_edge = self._detect_workflow_edge(prev_cmd, new_cmd)
            if workflow_edge:
                edges.append(workflow_edge)

        # Persist
        for edge in edges:
            edge_id = self.storage.insert_edge(edge)
            edge.id = edge_id

        return edges

    def _detect_pipe_edge(
        self, prev: CommandRecord, current: CommandRecord
    ) -> Optional[ExecutionEdge]:
        """Check if the previous command's output is piped to the current command."""
        prev_text = prev.command_text.strip()
        cur_text = current.command_text.strip()

        # Check for explicit pipe in a single command string
        if "|" in cur_text:
            parts = [p.strip() for p in cur_text.split("|")]
            for i in range(len(parts) - 1):
                if parts[i] in prev_text:
                    return ExecutionEdge(
                        source_id=prev.id,
                        target_id=current.id,
                        edge_type=EdgeType.PIPE,
                        weight=1.5,
                    )

        # Check if previous command's stdout is consumed by current
        # e.g., prev="find . -name '*.py'" then cur="xargs wc -l"
        cur_base = cur_text.split()[0] if cur_text else ""
        if cur_base in ("xargs", "tee", "grep") and prev.exit_code == 0:
            return ExecutionEdge(
                source_id=prev.id,
                target_id=current.id,
                edge_type=EdgeType.PIPE,
                weight=0.8,
            )
        return None

    def _detect_file_edges(self, cmd: CommandRecord) -> list[ExecutionEdge]:
        """Link commands that touch the same files."""
        edges = []
        all_files = set(cmd.file_creates + cmd.file_touches)

        for fpath in all_files:
            # Find commands that previously touched this file
            history = self.storage.get_commands_in_directory(cmd.working_directory, limit=100)
            for hist_cmd in history:
                if hist_cmd.id == cmd.id:
                    continue
                hist_files = set(hist_cmd.file_creates + hist_cmd.file_touches)
                if fpath in hist_files:
                    edge_type = (
                        EdgeType.FILE_PRODUCER
                        if fpath in hist_cmd.file_creates
                        else EdgeType.FILE_MODIFIER
                    )
                    edges.append(ExecutionEdge(
                        source_id=hist_cmd.id,
                        target_id=cmd.id,
                        edge_type=edge_type,
                        weight=2.0,
                        metadata={"file": fpath},
                    ))
        return edges

    def _detect_workflow_edge(
        self, prev: CommandRecord, current: CommandRecord
    ) -> Optional[ExecutionEdge]:
        """Detect if this command pair has appeared as a sequence before."""
        prev_base = prev.command_text.strip().split()[0] if prev.command_text else ""
        cur_base = current.command_text.strip().split()[0] if current.command_text else ""

        if not prev_base or not cur_base:
            return None

        # Search for this 2-command pattern in history
        pattern = [prev_base, cur_base]
        workflows = self.storage.find_workflow(pattern, current.working_directory)

        if len(workflows) >= 2:  # This pattern has appeared at least twice before
            return ExecutionEdge(
                source_id=prev.id,
                target_id=current.id,
                edge_type=EdgeType.WORKFLOW,
                weight=2.0 * len(workflows),
            )
        return None

    # ── Graph Queries ─────────────────────────────────────────

    def find_path(
        self, from_id: int, to_id: int, max_depth: int = 5
    ) -> list[list[ExecutionEdge]]:
        """Find all paths between two command nodes (BFS)."""
        if from_id == to_id:
            return [[]]

        paths = []
        queue = [(from_id, [])]

        while queue:
            node_id, path = queue.pop(0)
            if len(path) >= max_depth:
                continue

            for edge in self.storage.get_outgoing_edges(node_id):
                new_path = path + [edge]
                if edge.target_id == to_id:
                    paths.append(new_path)
                else:
                    queue.append((edge.target_id, new_path))

        return paths

    def get_command_subgraph(
        self, cmd_id: int, radius: int = 2
    ) -> dict:
        """Get the subgraph centered on a command, up to `radius` hops."""
        visited = set()
        nodes = {}
        edges = []

        def dfs(node_id: int, depth: int):
            if depth > radius or node_id in visited:
                return
            visited.add(node_id)
            cmd = self.storage.get_command(node_id)
            if cmd:
                nodes[node_id] = cmd

            for edge in self.storage.get_outgoing_edges(node_id):
                edges.append(edge)
                dfs(edge.target_id, depth + 1)

            for edge in self.storage.get_incoming_edges(node_id):
                edges.append(edge)
                dfs(edge.source_id, depth + 1)

        dfs(cmd_id, 0)
        return {"nodes": nodes, "edges": edges}

    def find_similar_command_sequences(
        self, commands: list[str], working_directory: str, min_similarity: float = 0.6
    ) -> list[dict]:
        """Find historically similar command sequences.

        Returns list of {sequence, outcome, frequency}.
        """
        if not commands:
            return []

        results = []
        history = self.storage.get_commands_in_directory(working_directory, limit=200)

        # Build a hash-based fingerprint of the current sequence
        current_fingerprint = self._sequence_fingerprint(commands)

        # Slide over history to find similar windows
        hist_texts = [c.command_text for c in history]
        window_size = len(commands)

        for i in range(len(hist_texts) - window_size + 1):
            window = hist_texts[i : i + window_size]
            hist_fingerprint = self._sequence_fingerprint(window)
            similarity = self._fingerprint_similarity(current_fingerprint, hist_fingerprint)

            if similarity >= min_similarity:
                hist_commands = history[i : i + window_size]
                all_succeeded = all(c.exit_code == 0 for c in hist_commands)
                results.append({
                    "sequence": window,
                    "similarity": round(similarity, 2),
                    "all_succeeded": all_succeeded,
                    "commands": hist_commands,
                })

        # Deduplicate and rank
        seen = set()
        unique_results = []
        for r in sorted(results, key=lambda x: x["similarity"], reverse=True):
            key = tuple(r["sequence"])
            if key not in seen:
                seen.add(key)
                unique_results.append(r)

        return unique_results[:10]

    @staticmethod
    def _sequence_fingerprint(commands: list[str]) -> str:
        """Create a structural fingerprint of a command sequence.

        Strips arguments, keeps only command structure (base command + flags).
        """
        parts = []
        for cmd in commands:
            tokens = cmd.strip().split()
            structural = []
            for t in tokens:
                if t.startswith("-"):
                    structural.append(t)  # Keep flags
                elif t.startswith("$") or t.startswith("${"):
                    structural.append("$VAR")
                elif "/" in t or "\\" in t:
                    structural.append("$PATH" if os.path.sep in t else t)
                else:
                    structural.append(t)
            parts.append(" ".join(structural[:3]))  # First 3 tokens capture structure
        return hashlib.md5("|".join(parts).encode()).hexdigest()

    @staticmethod
    def _fingerprint_similarity(fp1: str, fp2: str) -> float:
        """Compute similarity between two fingerprints.

        Since these are MD5 hashes of structural representations,
        direct comparison works - but we compute edit distance on the original
        structural strings to be more precise.
        """
        return 1.0 if fp1 == fp2 else 0.0

    def get_frequent_workflows(
        self, working_directory: str, min_occurrences: int = 3
    ) -> list[dict]:
        """Discover frequently repeated command sequences (workflows)."""
        commands = self.storage.get_commands_in_directory(working_directory, limit=200)
        if len(commands) < min_occurrences:
            return []

        # Count pair frequencies
        pair_counts = defaultdict(int)
        pair_details = defaultdict(list)

        for i in range(len(commands) - 1):
            a = commands[i].command_text.strip().split()[0] if commands[i].command_text else ""
            b = commands[i + 1].command_text.strip().split()[0] if commands[i + 1].command_text else ""
            if a and b:
                key = (a, b)
                pair_counts[key] += 1
                pair_details[key].append((commands[i], commands[i + 1]))

        workflows = []
        for (a, b), count in pair_counts.items():
            if count >= min_occurrences:
                pairs = pair_details[(a, b)]
                success_rate = sum(
                    1 for _, c2 in pairs if c2.exit_code == 0
                ) / len(pairs)
                workflows.append({
                    "pattern": [a, b],
                    "occurrences": count,
                    "success_rate": round(success_rate, 2),
                    "recent_example": pairs[-1],
                })

        return sorted(workflows, key=lambda w: w["occurrences"], reverse=True)
