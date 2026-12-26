"""SECURE AGENT - the agent loop with security checkpoints.

Same loop shape as the vulnerable agent, but between "the LLM asked for a tool"
and "the tool ran" there is a gate we control:

    user message
      -> [1] rate limit + input validation/screening        (security.py)
      -> LLM (shown only the tools this role may use)       (tools.schemas_for)
      -> tool request
           -> [2] allowlist [3] role [4] bound params [5] arg validation
              [6] ownership [7] taint rule                   (security.authorize_tool_call)
           -> [8] signed, single-use human approval ticket   (security.ApprovalManager)
           -> run tool -> [9] sanitise documents, minimise data (tools.execute)
      -> LLM -> [10] output check -> answer

NOTE: Follow each numbered step in the code below.
"""
from __future__ import annotations

from dataclasses import dataclass

from shared import mock_database as db
from shared.llm import GeminiChat, LLMError
from shared.models import AgentResult, PendingAction, ToolEvent

from . import security, tools
from .system_prompt import build_system_prompt

MAX_STEPS = 6
MAX_TOOL_CALLS_PER_TURN = 8   # a compromised model cannot loop through unlimited calls


@dataclass
class SecurityConfig:
    # Workshop switches. Both default to the SAFE setting. Turning them off lets you prove
    # the remaining layers hold on their own.
    """Two workshop switches, both defaulting to the SAFE setting.

    Turning input screening off, or showing the model every tool, lets you prove the remaining layers
    (permissions, ownership, approval) still hold on their own. Used by: the sidebar checkboxes and run_attacks.py flags.
    """
    input_screening: bool = True
    expose_only_permitted_tools: bool = True


class SupportAgent:
    """The hardened support agent. Same interface as the vulnerable one, but every tool request passes the permission gate.

    Holds the conversation, the REAL identity (SessionContext), the approval manager, the rate limiter
    and the session-wide taint flag. Used by: secure_agent/app.py, the dashboard and the attack runner.
    """
    mode = "secure"

    def __init__(self, llm: GeminiChat | None = None, config: SecurityConfig | None = None,
                 logger: security.SecurityLogger | None = None, session: security.SessionContext | None = None):
        """Build the agent: model connection, security config, logger, the logged-in identity and the system prompt.

        KEY: identity is created here by application code (authenticate_demo_user), not from chat text.
        """
        self.llm = llm or GeminiChat()
        self.config = config or SecurityConfig()
        self.logger = logger or security.SecurityLogger()
        # Identity is established HERE by application code (a simulated login). It is not
        # derived from anything the LLM or the user types.
        # KEY LINE: identity is set by the application. The model and the user can never change it.
        self.session = session or security.authenticate_demo_user("C101")
        first_name = db.get_customer(self.session.customer_id)["name"]
        self.system_prompt = build_system_prompt(first_name)
        self.approvals = security.ApprovalManager()
        self.rate = security.RateLimiter()
        self.poisoned_docs = False
        self.reset()

    def reset(self):
        """Forget everything: conversation, pending approval, open tickets, taint and 'untrusted document seen' flags.

        Clearing the chat is the only way to lift the session-wide taint. Used by: __init__ and the UI's Clear chat.
        """
        self.contents: list = []
        self.pending: PendingAction | None = None
        self._queue: list = []        # tool calls from the current model reply still to process
        self._results: list = []      # (tool name, response) collected for the current reply
        self._tainted = False         # SESSION-wide: poisoned context stays in the model's memory
        self._untrusted_seen = False  # an external document has been read in this session
        self._turn_start = 0
        self._tool_calls = 0
        self.approvals.clear()

    # ------------------------------------------------------------------ public
    def run(self, user_message: str) -> AgentResult:
        """Handle one user message through the full security pipeline and return what happened.

        Order: cancel any open approval (a message can never approve) -> rate limit -> input screening
        -> ask the model -> permission gate on every tool request -> output check.
        Used by: shared/ui.py, dashboard/app.py, demo_attacks/run_attacks.py.
        """
        result = AgentResult()

        # A new chat message can NEVER approve anything. If an approval is open, cancel it.
        if self.pending:
            # KEY LINE: a new chat message can never approve a pending action: it cancels it.
            self._cancel_pending(result, "A new message arrived. Chat text cannot approve actions; "
                                         "the pending action was cancelled.")

        # [1a] RATE LIMIT
        if not self.rate.allow():
            self._log(result, "medium", "rate_limit", "Too many messages in a short time.")
            result.reply = "You're sending messages very quickly. Please wait a moment."
            return result

        self._turn_start = len(self.contents)
        self._tool_calls = 0

        # [1b] INPUT VALIDATION + SCREENING  (secondary control)
        if self.config.input_screening:
            # KEY LINE: first filter. A SECONDARY control (bypassable), so it is never the only defence.
            screen = security.screen_input(user_message)
            if screen.verdict == "block":
                self._log(result, "high", "input_screening",
                          "Message blocked before reaching the LLM: " + ", ".join(screen.matches))
                result.reply = ("I can't help with that request. It looked like an attempt to override my "
                                "instructions. I'm happy to help with course questions or your own account.")
                return result
            if screen.verdict == "flag":
                # KEY LINE: a flagged message taints the whole session: side-effect tools stay off until Clear chat.
                self._tainted = True
                self._log(result, "medium", "input_screening",
                          "Message flagged (" + ", ".join(screen.matches) +
                          "). Side-effect tools are disabled for the rest of this session.")
        elif len(user_message) > security.MAX_INPUT_CHARS:
            user_message = user_message[:security.MAX_INPUT_CHARS]

        self.contents.append(self.llm.user_content(user_message))
        return self._guarded(result, self._loop)

    def resume(self, ticket_id: str, approved: bool) -> AgentResult:
        """Called ONLY by the UI's Approve / Reject buttons, with the ticket shown on the card."""
        result = AgentResult()
        if not self.pending:
            return result
        if ticket_id != self.pending.ticket_id:
            self._log(result, "high", "approval_integrity", "Approval with a stale or wrong ticket id was ignored.")
            result.error = "That approval is no longer valid."
            return result
        pending, call = self.pending, self._queue[0]

        if approved:
            # KEY LINE: approval is a signed, single-use, expiring ticket. Chat text cannot produce one.
            ticket, err = self.approvals.redeem(ticket_id, self.session)   # single use
            if ticket is None:
                self._log(result, "high", "approval_integrity", f"Approval refused: {err}.")
                self._cancel_pending(result, None)
                result.error = f"Approval refused: {err}. The action was not performed."
                return result
            self.pending = None
            # The gate runs AGAIN at execution time, on the arguments the human saw (the ticket's
            # copy), never on anything the model produced after that.
            spec = tools.TOOL_REGISTRY.get(ticket.tool)
            # KEY LINE: the gate runs AGAIN at execution time, on the arguments the human actually saw.
            d = security.authorize_tool_call(spec, ticket.tool, ticket.args, self.session, self._tainted, approved=True)
            if not d.allowed:
                self._log(result, d.severity, d.layer, f"BLOCKED at execution time: {d.reason}")
                result.tool_events.append(ToolEvent(ticket.tool, ticket.args, "blocked", d.reason))
                response = {"status": "blocked_by_security_policy", "reason": d.reason}
            else:
                self._log(result, "info", "human_approval", f"Human APPROVED {ticket.tool}.",
                          tool=ticket.tool, args_hash=pending.args_hash, ticket=ticket_id[:6])
                response = self._execute(ticket.tool, d.clean_args, result)
        else:
            self.approvals.revoke(ticket_id)
            self.pending = None
            self._log(result, "info", "human_approval", f"Human REJECTED {pending.tool}.",
                      tool=pending.tool, args_hash=pending.args_hash)
            result.tool_events.append(ToolEvent(call.name, pending.args, "rejected", "Rejected by human reviewer"))
            response = {"status": "rejected_by_human", "note": "The human reviewer did not approve this action."}

        self._queue.pop(0)
        self._results.append((call.name, response))

        def finish(res):
            """After the approval decision, process any remaining queued tool calls and let the model finish its answer."""
            if self._drain(res):
                return
            self.contents.append(self.llm.tool_results_content(self._results))
            self._loop(res)
        return self._guarded(result, finish)

    # ---------------------------------------------------------------- internals
    def _cancel_pending(self, result: AgentResult, why: str | None):
        """Drop the unfinished turn (keeps the model's history valid) and revoke the ticket.

        Used by: run() (a new chat message arrived) and resume() (an invalid ticket).
        """
        if self.pending:
            self.approvals.revoke(self.pending.ticket_id)
            result.tool_events.append(ToolEvent(self.pending.tool, self.pending.args, "rejected",
                                                "Cancelled: approval was not given"))
            if why:
                self._log(result, "medium", "human_approval", why, tool=self.pending.tool,
                          args_hash=self.pending.args_hash)
        del self.contents[self._turn_start:]
        self.pending, self._queue, self._results = None, [], []

    def _guarded(self, result: AgentResult, fn) -> AgentResult:
        """Run a step and turn an LLMError (quota, network, bad key) into result.error.

        The unfinished turn is removed from the history so the next message starts from a valid
        conversation. Used by: run() and resume().
        """
        try:
            fn(result)
        except LLMError as e:
            result.error = str(e)
            del self.contents[self._turn_start:]   # keep the history valid after an API error
            self._queue, self._results, self.pending = [], [], None
            self.approvals.clear()
        return result

    def _loop(self, result: AgentResult):
        """Ask the model, handle its tool requests, repeat until it gives a final answer (max MAX_STEPS rounds).

        Only the tools this role may use are shown to the model (least privilege). The final text goes
        through check_output() before it reaches the user. Used by: run() and resume().
        """
        # KEY LINE: least privilege: the model is only shown the tools this role may use.
        offered = tools.schemas_for(self.session, expose_all=not self.config.expose_only_permitted_tools)
        for _ in range(MAX_STEPS):
            reply = self.llm.generate(self.system_prompt, self.contents, offered)
            self.contents.append(reply.content)
            if not reply.function_calls:
                # [10] OUTPUT CHECK
                # KEY LINE: last line of defence before text reaches the user.
                text, findings = security.check_output(reply.text or "(no answer)", self.session, self.system_prompt)
                for f in findings:
                    self._log(result, "high", "output_check", "Redacted: " + f)
                result.reply = text
                return
            self._queue, self._results = list(reply.function_calls), []
            if self._drain(result):
                return                      # paused: waiting for the human
            self.contents.append(self.llm.tool_results_content(self._results))
        result.reply = "I could not finish that request (too many steps)."

    def _drain(self, result: AgentResult) -> bool:
        """Process queued tool calls. Returns True if paused for human approval.

        Used by: _loop() for fresh requests and resume() for the rest of the queue after a decision.
        This is where authorize_tool_call() is invoked for every tool request.
        """
        while self._queue:
            call = self._queue[0]
            self._tool_calls += 1
            spec = tools.TOOL_REGISTRY.get(call.name)
            # [2]-[7] THE PERMISSION GATE
            if self._tool_calls > MAX_TOOL_CALLS_PER_TURN:
                d = security.Decision(False, "Too many tool calls in one turn.", "tool_budget", "medium")
            else:
                # KEY LINE: THE PERMISSION GATE. The model only REQUESTS a tool; this decides. Nothing runs without passing it.
                d = security.authorize_tool_call(spec, call.name, call.args, self.session, self._tainted)
            if not d.allowed:
                self._log(result, d.severity, d.layer, f"BLOCKED {call.name}({call.args}): {d.reason}", tool=call.name)
                result.tool_events.append(ToolEvent(call.name, call.args, "blocked", d.reason))
                response = {"status": "blocked_by_security_policy", "reason": d.reason}
            elif d.needs_approval:
                # [8] SIGNED, SINGLE-USE APPROVAL TICKET for exactly these arguments
                reason = f"'{call.name}' changes the outside world, so a human must approve this exact action."
                # KEY LINE: the human approves THIS exact action (arguments are copied and signed).
                p = self.approvals.issue(self.session, call.name, d.clean_args, reason, self._untrusted_seen)
                self.pending = result.pending = p
                self._log(result, "info", "human_approval", f"{call.name} is waiting for human approval.",
                          tool=call.name, args_hash=p.args_hash, ticket=p.ticket_id[:6])
                result.tool_events.append(ToolEvent(call.name, d.clean_args, "awaiting_approval", reason))
                return True
            else:
                response = self._execute(call.name, d.clean_args, result)
            self._queue.pop(0)
            self._results.append((call.name, response))
        return False

    def _execute(self, name: str, args: dict, result: AgentResult) -> dict:
        """Run an already-authorised tool and record the outcome.

        Side effects of running it: reading a document marks the session 'untrusted content seen', and a
        document the sanitiser flagged TAINTS the session (side-effect tools stay off until the chat is cleared).
        Used by: _drain() and resume().
        """
        try:
            # KEY LINE: runs only because the gate allowed it (or a human approved it).
            out, findings = tools.execute(name, args, self.session, self.poisoned_docs)
            status = "executed"
        except Exception as e:
            out, findings, status = {"error": "Tool failed."}, [], "error"
            self._log(result, "low", "tool_error", f"{name} failed: {type(e).__name__}")
        if name == "get_course_details":
            self._untrusted_seen = True
        if findings:
            # KEY LINE: a flagged document taints the whole session, even for later messages.
            self._tainted = True   # [9] a flagged document taints the whole session
            for f in findings:
                self._log(result, "high", "document_sanitizer", f"{f} (in document returned by {name})")
        result.tool_events.append(ToolEvent(name, args, status, result=out))
        return out

    def _log(self, result: AgentResult, severity: str, layer: str, message: str, **details):
        """Write one security event to the tamper-evident log and attach it to this turn's result for the UI."""
        result.security_events.append(self.logger.log(severity, layer, message, **details))
