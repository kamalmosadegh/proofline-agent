# Proofline — audit log
#
# Every run leaves a trace: what it saw, decided, called and got back.
# The trace is the receipt. Append-only JSONL, one line per event.
"""Append-only JSONL audit log. One line per decision, with its reason."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path


def new_run_id() -> str:
    return uuid.uuid4().hex[:12]


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class AuditLog:
    """Writes JSONL events. Also keeps an in-memory list so the pipeline
    can build the run report without re-reading the file."""

    def __init__(self, path: Path, run_id: str | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id or new_run_id()
        self.events: list[dict] = []

    def _write(self, event: dict) -> dict:
        event = {"run_id": self.run_id, "ts": utcnow_iso(), **event}
        self.events.append(event)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")
        return event

    def decision(
        self,
        stage: str,
        decision: str,
        reason: str,
        details: dict | None = None,
    ) -> dict:
        """A decision and its reason — the core of the audit trail."""
        return self._write(
            {
                "type": "decision",
                "stage": stage,
                "decision": decision,
                "reason": reason,
                "details": details or {},
            }
        )

    def tool_call(
        self,
        stage: str,
        tool: str,
        target: str,
        result: str,
        details: dict | None = None,
    ) -> dict:
        """A tool call and what came back (targets only, never secrets or
        full untrusted content — excerpts at most)."""
        return self._write(
            {
                "type": "tool_call",
                "stage": stage,
                "tool": tool,
                "target": target,
                "result": result,
                "details": details or {},
            }
        )

    def event(self, stage: str, event: str, details: dict | None = None) -> dict:
        return self._write(
            {"type": "event", "stage": stage, "event": event, "details": details or {}}
        )

    def kill(self, stage: str, reason: str) -> dict:
        """A kill-switch halt. Always written, even mid-flight."""
        return self._write(
            {
                "type": "kill_switch",
                "stage": stage,
                "decision": "HALTED",
                "reason": reason,
                "details": {},
            }
        )
