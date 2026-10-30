"""
CYVERION Execution Tracer — Real-time Line-by-Line Subprocess and Event Instrumentation
Provides safe subprocess streaming, secret redaction, event sequencing,
bounded memory buffers, MongoDB persistence, and WebSocket real-time delivery.
"""
from __future__ import annotations

import asyncio
import os
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Set, Callable, AsyncGenerator

from database import get_db

# Sensitive pattern regexes for secret redaction
_REDACT_PATTERNS = [
    (re.compile(r"(?i)(api[_-]?key|secret|token|password|auth[_-]?header|bearer\s+)([=:]\s*['\"]?)([a-zA-Z0-9_\-\.]{8,})(['\"]?)"), r"\1\2[REDACTED]\4"),
    (re.compile(r"(?i)(eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)(-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]+?-----END [A-Z ]+ PRIVATE KEY-----)"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)(mongodb(?:\+srv)?:\/\/[^:]+:)([^@]+)(@)"), r"\1[REDACTED]\3"),
]


def redact_sensitive(text: str) -> str:
    """Redact tokens, credentials, private keys, and passwords before display or persistence."""
    if not text or not isinstance(text, str):
        return text or ""
    res = text
    for pattern, repl in _REDACT_PATTERNS:
        res = pattern.sub(repl, res)
    return res


class ExecutionEvent:
    """Represents a discrete line or structured event in the execution trace."""

    def __init__(
        self,
        assessment_id: str,
        execution_id: str,
        seq: int,
        module: str,
        stage: str,
        tool: str,
        stream: str,
        level: str,
        message: str,
        data: Optional[Dict[str, Any]] = None,
        event_id: Optional[str] = None,
        timestamp: Optional[str] = None
    ):
        self.event_id = event_id or f"EVT-{uuid.uuid4().hex[:12].upper()}"
        self.assessment_id = assessment_id
        self.execution_id = execution_id
        self.seq = seq
        self.timestamp = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        self.module = module  # e.g., "MODULE-1", "MODULE-2", "AIML", "AUTOFIX", "SYSTEM"
        self.stage = stage    # e.g., "DNS", "NETWORK", "SAST", "VALIDATION", "REPORT"
        self.tool = tool      # e.g., "dig", "nmap", "dnspython", "python-ast", "cyverion-ml"
        self.stream = stream  # "STDOUT", "STDERR", "STRUCTURED", "SYSTEM"
        self.level = level    # "INFO", "WARN", "ERROR", "DEBUG", "SUCCESS"
        self.message = redact_sensitive(message)
        self.data = data or {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "assessment_id": self.assessment_id,
            "execution_id": self.execution_id,
            "seq": self.seq,
            "timestamp": self.timestamp,
            "module": self.module,
            "stage": self.stage,
            "tool": self.tool,
            "stream": self.stream,
            "level": self.level,
            "message": self.message,
            "data": self.data
        }


class ExecutionTracer:
    """
    Manages state, event sequencing, active subprocesses,
    and subscribers for a single assessment session.
    """

    def __init__(self, assessment_id: str, title: str = "", target: str = "", module_scope: str = "both"):
        self.assessment_id = assessment_id
        self.execution_id = f"EXEC-{uuid.uuid4().hex[:8].upper()}"
        self.title = title or f"Security Assessment {assessment_id}"
        self.target = target
        self.module_scope = module_scope
        self.current_seq = 0
        self.status = "QUEUED"  # QUEUED, RUNNING, COMPLETED, FAILED, CANCELLED
        self.current_stage = "INITIALIZATION"
        self.current_tool = "orchestrator"
        self.start_time = time.time()
        self.end_time: Optional[float] = None

        # Bounded in-memory event buffer for instant replay
        self.max_buffer_size = 5000
        self.events_buffer: List[ExecutionEvent] = []

        # Active subprocess tracking for safe cancellation
        self.active_processes: Set[asyncio.subprocess.Process] = set()
        self.is_cancelled = False

        # Live WebSocket subscribers
        self.subscribers: Set[asyncio.Queue] = set()

        # Stages checklist
        self.stages_status: Dict[str, Dict[str, Any]] = {}

        # Findings and patches collected
        self.findings: List[Dict[str, Any]] = []
        self.patches: List[Dict[str, Any]] = []
        self.command_runs: List[Dict[str, Any]] = []

        # Persist initial assessment record
        self._init_assessment_record()

    def _init_assessment_record(self):
        try:
            db = get_db()
            db.workflow_assessments.update_one(
                {"assessment_id": self.assessment_id},
                {
                    "$setOnInsert": {
                        "assessment_id": self.assessment_id,
                        "execution_id": self.execution_id,
                        "title": self.title,
                        "target": self.target,
                        "module_scope": self.module_scope,
                        "status": self.status,
                        "created_at": datetime.now(timezone.utc),
                        "total_events": 0,
                        "findings_count": 0,
                        "patches_count": 0,
                        "duration_seconds": 0.0,
                        "summary": {}
                    }
                },
                upsert=True
            )
        except Exception as e:
            print(f"[ExecutionTracer] Failed to initialize DB assessment record: {e}")

    def emit_event(
        self,
        module: str,
        stage: str,
        tool: str,
        stream: str,
        level: str,
        message: str,
        data: Optional[Dict[str, Any]] = None
    ) -> ExecutionEvent:
        """Create, record, persist, and broadcast an execution event."""
        self.current_seq += 1
        self.current_stage = stage
        self.current_tool = tool

        ev = ExecutionEvent(
            assessment_id=self.assessment_id,
            execution_id=self.execution_id,
            seq=self.current_seq,
            module=module,
            stage=stage,
            tool=tool,
            stream=stream,
            level=level,
            message=message,
            data=data
        )

        # Buffer in memory
        self.events_buffer.append(ev)
        if len(self.events_buffer) > self.max_buffer_size:
            self.events_buffer.pop(0)

        # Persist to MongoDB asynchronously in background
        ev_dict = ev.to_dict()
        try:
            db = get_db()
            db.workflow_events.insert_one(ev_dict)
            db.workflow_assessments.update_one(
                {"assessment_id": self.assessment_id},
                {
                    "$set": {
                        "status": self.status,
                        "current_stage": stage,
                        "current_tool": tool,
                        "total_events": self.current_seq,
                        "updated_at": datetime.now(timezone.utc),
                        "duration_seconds": round(time.time() - self.start_time, 2)
                    }
                }
            )
        except Exception:
            pass

        # Broadcast to WebSocket subscriber queues
        dead_subscribers = []
        for q in self.subscribers:
            try:
                q.put_nowait(ev_dict)
            except Exception:
                dead_subscribers.append(q)
        for dead in dead_subscribers:
            self.subscribers.discard(dead)

        return ev

    def set_stage(self, stage_name: str, status: str, description: str = ""):
        """Update or register a pipeline stage state."""
        self.stages_status[stage_name] = {
            "stage": stage_name,
            "status": status,  # WAITING, RUNNING, COMPLETED, FAILED, SKIPPED
            "description": description,
            "updated_at": datetime.now(timezone.utc).isoformat()
        }
        self.emit_event(
            module="SYSTEM",
            stage=stage_name,
            tool="stage-manager",
            stream="STRUCTURED",
            level="INFO" if status != "FAILED" else "ERROR",
            message=f"Stage '{stage_name}' changed state to {status}: {description}",
            data={"stage_status": status, "description": description}
        )

    async def stream_subprocess(
        self,
        cmd: List[str],
        module: str,
        stage: str,
        tool: str,
        timeout: int = 120,
        env: Optional[Dict[str, str]] = None,
        cwd: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Execute an external tool asynchronously via subprocess without shell=True,
        streaming stdout and stderr line-by-line in real time as output arrives.
        """
        if self.is_cancelled:
            self.emit_event(module, stage, tool, "SYSTEM", "WARN", f"Subprocess cancelled before start: {' '.join(cmd)}")
            return {"exit_code": -1, "stdout": "", "stderr": "Cancelled", "duration_ms": 0}

        cmd_str = " ".join(cmd)
        start_ts = time.time()
        self.emit_event(
            module=module,
            stage=stage,
            tool=tool,
            stream="SYSTEM",
            level="INFO",
            message=f"Spawning executable: {cmd[0]} (Arguments: {' '.join(cmd[1:])})",
            data={"cmd": cmd, "timeout": timeout}
        )

        stdout_lines: List[str] = []
        stderr_lines: List[str] = []
        proc = None

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                cwd=cwd
            )
            self.active_processes.add(proc)
            pid = proc.pid
            self.emit_event(
                module=module,
                stage=stage,
                tool=tool,
                stream="SYSTEM",
                level="INFO",
                message=f"Process started [PID {pid}]",
                data={"pid": pid}
            )

            async def read_stream(stream_reader, stream_name: str, container: List[str]):
                while True:
                    line_bytes = await stream_reader.readline()
                    if not line_bytes:
                        break
                    # Decode safely handling Unicode and incomplete byte sequences
                    raw_line = line_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                    if raw_line:
                        container.append(raw_line)
                        level = "WARN" if stream_name == "STDERR" and any(k in raw_line.lower() for k in ["err", "fail", "fatal"]) else "INFO"
                        self.emit_event(
                            module=module,
                            stage=stage,
                            tool=tool,
                            stream=stream_name,
                            level=level,
                            message=raw_line,
                            data={"pid": pid, "stream": stream_name}
                        )

            await asyncio.wait_for(
                asyncio.gather(
                    read_stream(proc.stdout, "STDOUT", stdout_lines),
                    read_stream(proc.stderr, "STDERR", stderr_lines)
                ),
                timeout=timeout
            )
            exit_code = await proc.wait()

        except asyncio.TimeoutError:
            if proc:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
            duration_ms = int((time.time() - start_ts) * 1000)
            self.emit_event(
                module=module,
                stage=stage,
                tool=tool,
                stream="SYSTEM",
                level="ERROR",
                message=f"Process timed out after {timeout} seconds: {cmd[0]}",
                data={"timeout": timeout, "duration_ms": duration_ms}
            )
            return {
                "exit_code": -99,
                "stdout": "\n".join(stdout_lines),
                "stderr": f"Timed out after {timeout}s",
                "duration_ms": duration_ms
            }

        except Exception as e:
            duration_ms = int((time.time() - start_ts) * 1000)
            self.emit_event(
                module=module,
                stage=stage,
                tool=tool,
                stream="SYSTEM",
                level="ERROR",
                message=f"Subprocess execution error: {e}",
                data={"error": str(e), "duration_ms": duration_ms}
            )
            return {
                "exit_code": -1,
                "stdout": "\n".join(stdout_lines),
                "stderr": str(e),
                "duration_ms": duration_ms
            }

        finally:
            if proc in self.active_processes:
                self.active_processes.remove(proc)

        duration_ms = int((time.time() - start_ts) * 1000)
        self.emit_event(
            module=module,
            stage=stage,
            tool=tool,
            stream="SYSTEM",
            level="SUCCESS" if exit_code == 0 else "WARN",
            message=f"Process exited with code {exit_code} (Duration: {duration_ms}ms)",
            data={"pid": pid, "exit_code": exit_code, "duration_ms": duration_ms}
        )

        run_record = {
            "cmd": cmd,
            "tool": tool,
            "exit_code": exit_code,
            "duration_ms": duration_ms,
            "stdout": "\n".join(stdout_lines),
            "stderr": "\n".join(stderr_lines),
            "executed_at": datetime.now(timezone.utc).isoformat()
        }
        self.command_runs.append(run_record)

        return {
            "exit_code": exit_code,
            "stdout": "\n".join(stdout_lines),
            "stderr": "\n".join(stderr_lines),
            "duration_ms": duration_ms
        }

    def cancel(self):
        """Cancel the entire assessment and kill all active subprocesses safely."""
        self.is_cancelled = True
        self.status = "CANCELLED"
        self.end_time = time.time()
        self.emit_event("SYSTEM", "CANCELLATION", "supervisor", "SYSTEM", "WARN", "Assessment execution cancelled by administrator.")
        for proc in list(self.active_processes):
            try:
                proc.kill()
            except Exception:
                pass
        self.active_processes.clear()
        self._finalize_db()

    def complete(self, success: bool = True, error_msg: Optional[str] = None):
        """Mark assessment completed or failed and persist final stats."""
        self.end_time = time.time()
        self.status = "COMPLETED" if success else "FAILED"
        msg = "Assessment workflow completed successfully." if success else f"Assessment finished with errors: {error_msg}"
        self.emit_event(
            module="SYSTEM",
            stage="FINALIZATION",
            tool="supervisor",
            stream="SYSTEM",
            level="SUCCESS" if success else "ERROR",
            message=msg
        )
        self._finalize_db()

    def _finalize_db(self):
        try:
            db = get_db()
            duration = round((self.end_time or time.time()) - self.start_time, 2)
            db.workflow_assessments.update_one(
                {"assessment_id": self.assessment_id},
                {
                    "$set": {
                        "status": self.status,
                        "duration_seconds": duration,
                        "findings_count": len(self.findings),
                        "patches_count": len(self.patches),
                        "total_events": self.current_seq,
                        "stages": self.stages_status,
                        "findings": self.findings,
                        "patches": self.patches,
                        "completed_at": datetime.now(timezone.utc)
                    }
                }
            )
        except Exception as e:
            print(f"[ExecutionTracer] Error finalizing DB record: {e}")

    def add_subscriber(self, q: asyncio.Queue, last_seq: int = 0):
        """Add WebSocket subscriber and replay events newer than last_seq."""
        self.subscribers.add(q)
        # Replay missed events from memory or DB
        for ev in self.events_buffer:
            if ev.seq > last_seq:
                try:
                    q.put_nowait(ev.to_dict())
                except Exception:
                    break

    def remove_subscriber(self, q: asyncio.Queue):
        self.subscribers.discard(q)


# In-memory registry of active and recently accessed tracers
_ACTIVE_TRACERS: Dict[str, ExecutionTracer] = {}


def get_or_create_tracer(assessment_id: str, title: str = "", target: str = "", module_scope: str = "both") -> ExecutionTracer:
    """Get active tracer or restore from database."""
    if assessment_id in _ACTIVE_TRACERS:
        return _ACTIVE_TRACERS[assessment_id]

    tracer = ExecutionTracer(assessment_id, title=title, target=target, module_scope=module_scope)
    # Check if existing in DB
    try:
        db = get_db()
        rec = db.workflow_assessments.find_one({"assessment_id": assessment_id})
        if rec:
            tracer.status = rec.get("status", "COMPLETED")
            tracer.target = rec.get("target", "")
            tracer.title = rec.get("title", tracer.title)
            tracer.module_scope = rec.get("module_scope", "both")
            tracer.current_seq = rec.get("total_events", 0)
            tracer.findings = rec.get("findings", [])
            tracer.patches = rec.get("patches", [])
            tracer.stages_status = rec.get("stages", {})

            # Load latest events into buffer
            events_cursor = db.workflow_events.find({"assessment_id": assessment_id}).sort("seq", 1).limit(500)
            for doc in events_cursor:
                ev = ExecutionEvent(
                    assessment_id=doc["assessment_id"],
                    execution_id=doc["execution_id"],
                    seq=doc["seq"],
                    module=doc["module"],
                    stage=doc["stage"],
                    tool=doc["tool"],
                    stream=doc["stream"],
                    level=doc["level"],
                    message=doc["message"],
                    data=doc.get("data", {}),
                    event_id=doc.get("event_id"),
                    timestamp=doc.get("timestamp")
                )
                tracer.events_buffer.append(ev)
    except Exception as e:
        print(f"[ExecutionTracer] Could not restore from DB: {e}")

    _ACTIVE_TRACERS[assessment_id] = tracer
    return tracer


def get_tracer(assessment_id: str) -> Optional[ExecutionTracer]:
    if assessment_id in _ACTIVE_TRACERS:
        return _ACTIVE_TRACERS[assessment_id]
    return get_or_create_tracer(assessment_id)
