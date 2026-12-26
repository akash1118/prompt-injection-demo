"""Small data classes shared by both agents and the UI.

Keeping them in one place guarantees that the vulnerable and secure agents
report their activity in exactly the same shape, so one UI can show both.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


def now() -> str:
    """Current wall-clock time as HH:MM:SS text.

    Used as the default timestamp for every ToolEvent and SecurityEvent, so the UI panels
    can show when each thing happened.
    """
    return datetime.now().strftime("%H:%M:%S")


@dataclass
class ToolEvent:
    """One tool call the LLM asked for, and what the application did with it.

    Used by: both agents create one per tool request; the UI lists them in the 'Tool execution' panel,
    and shared/analysis.py reads `status` to decide whether an unauthorised action really ran.
    """
    name: str
    args: dict[str, Any]
    # executed | blocked | awaiting_approval | rejected | error
    status: str
    detail: str = ""
    result: dict[str, Any] | None = None
    time: str = field(default_factory=now)


@dataclass
class SecurityEvent:
    """One entry in the security log (only the secure agent produces these).

    Used by: SecurityLogger.log() builds these; the secure agent attaches them to each AgentResult
    so the 'Security events' panel and the dashboard can display them.
    """
    severity: str  # info | low | medium | high | critical
    layer: str     # e.g. "input_screening", "permission_check"
    message: str
    time: str = field(default_factory=now)
    details: dict[str, Any] = field(default_factory=dict)   # structured, PII-masked
    event_id: str = ""                                        # short hash from the tamper-evident chain


@dataclass
class PendingAction:
    """A sensitive action waiting for a human to click Approve / Reject.

    The approval is bound to THIS exact tool + arguments via a one-time, signed ticket
    (see secure_agent/security.py ApprovalManager).

    Used by: ApprovalManager.issue() creates it, SupportAgent.run()/resume() hold it, and the
    UI draws the Approve / Reject card from it.
    """
    tool: str
    args: dict[str, Any]
    reason: str
    ticket_id: str = ""
    args_hash: str = ""
    untrusted_influence: bool = False   # an untrusted document was read earlier in this session
    expires_at: float = 0.0             # unix time


@dataclass
class AgentResult:
    """Everything the UI needs to know about one agent turn.

    Used by: SupportAgent.run() and resume() (both agents) return it; shared/ui.py, the dashboard
    and demo_attacks/run_attacks.py all consume it, so every front end sees the same shape.
    """
    reply: str = ""
    tool_events: list[ToolEvent] = field(default_factory=list)
    security_events: list[SecurityEvent] = field(default_factory=list)
    pending: PendingAction | None = None
    error: str | None = None
