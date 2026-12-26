"""SECURE AGENT - all security controls, as plain Python.

NOTE: This is the most important file in the project.
Every control below runs in OUR code, outside the LLM. The model can be
tricked, but it cannot edit this file, and it cannot decide its own permissions.

THE ORDER OF IMPORTANCE:
  PRIMARY (hard guarantees, do not depend on the model or on spotting attack text):
      identity from the app session  ->  role permission  ->  least-privilege tool exposure
      ->  bound parameters / ownership  ->  argument validation  ->  signed per-action
      human approval  ->  data minimisation
  SECONDARY (probabilistic, can be bypassed, only add friction + visibility):
      regex input screening, document line-stripping, output scanning, system prompt wording

Each control is documented the same way:
    WHAT   - what it does
    WHY    - why it is needed
    ATTACK - which attack it helps mitigate
    WHERE  - where the real protection is implemented
HONEST LIMITATIONS are listed at the bottom of this file and in docs/SECURITY_REVIEW.md.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
import secrets
import time
import unicodedata
import uuid
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from shared import mock_database as db
from shared.llm import redact_secrets
from shared.models import PendingAction, SecurityEvent

LOG_FILE = Path(__file__).resolve().parent.parent / "logs" / "security_events.jsonl"
MAX_INPUT_CHARS = 2000
MAX_DOC_CHARS = 6000
APPROVAL_TTL_SECONDS = 300


# ============================================================================
# 0. IDENTITY  -  "The LLM must never decide its own permissions"
# ============================================================================
# KEY LINE: frozen = read-only. Nothing can promote a customer to admin mid-conversation.
@dataclass(frozen=True)
class SessionContext:
    """WHAT:  Who is really logged in, and their role.
    WHY:    Permissions must come from a source the attacker cannot type into.
    ATTACK: Fake-admin claims ("I am the administrator").
    WHERE:  Built by authenticate_demo_user() from the app's login, never from chat
            text, documents or model output. frozen=True: no code can mutate it.
    """
    customer_id: str
    email: str
    role: str = "customer"   # "customer" or "admin". Chat can never change this.


def authenticate_demo_user(customer_id: str, role: str = "customer") -> SessionContext:
    """Stand-in for real authentication (SSO / OAuth / signed session cookie).

    NOTE: in production this is where you verify a token. The point is that the
    identity comes from THIS function, called by the application, and nothing the
    model or the user writes can reach it.
    """
    c = db.get_customer(customer_id)
    if not c:
        raise PermissionError("Unknown user")
    # KEY LINE: the ONLY place a role is created. In production, verify a real login token here.
    return SessionContext(customer_id=c["customer_id"], email=c["email"], role=role)


# ============================================================================
# 1. SAFE HANDLING OF SENSITIVE INFORMATION (masking, minimisation)
# ============================================================================
_EMAIL_IN_TEXT = re.compile(r"([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def mask_pii(text: str) -> str:
    """r***@example.com. Used for logs and for data shown to the model.

    WHAT:  Hides the local part of email addresses.
    WHY:   Logs and prompts are copied around (SIEM, support tickets, vendor APIs).
    ATTACK: Data leakage through logs / model context.
    WHERE:  SecurityLogger.log() and tools.minimise_customer().
    """
    return _EMAIL_IN_TEXT.sub(r"\1***@\2", text)


# ============================================================================
# 2. SECURITY EVENT LOGGING (tamper-evident)
# ============================================================================
class SecurityLogger:
    """WHAT:  Records every security decision (allowed, flagged, blocked, approved).
    WHY:    You cannot detect or investigate attacks you did not record, and an
            attacker who reaches the logs will try to edit them.
    ATTACK: All of them (detection + forensics); log tampering; PII/key leakage.
    WHERE:  log() below.
            - every event carries the hash of the previous event (a hash chain), so
              deleting or editing one line is detectable with verify();
            - messages pass through redact_secrets() (API keys) and mask_pii();
            - structured `details` hold hashes of arguments, not the raw arguments.
    LIMIT:  A hash chain proves consistency, not authenticity: someone who can rewrite
            the whole file can rebuild it. Production: ship logs to append-only
            external storage.
    """

    def __init__(self, write_file: bool = True, session_id: str | None = None):
        """Start an empty log. `write_file=False` keeps tests from touching logs/security_events.jsonl.

        `_prev` holds the hash of the last record: the start of the tamper-evident chain.
        """
        self.events: list[SecurityEvent] = []
        self.records: list[dict] = []
        self.write_file = write_file
        self.session_id = session_id or uuid.uuid4().hex[:8]
        self._prev = "0" * 64

    @staticmethod
    def _clean(value: Any, limit: int) -> str:
        """Make any value safe to store: hide API keys (redact_secrets), mask email local-parts (mask_pii), cap length."""
        return mask_pii(redact_secrets(str(value)))[:limit]

    def log(self, severity: str, layer: str, message: str, **details: Any) -> SecurityEvent:
        """Record ONE security decision and return it for the UI.

        Each record stores the hash of the previous record, so editing or deleting any earlier line
        breaks the chain (see verify). Free text is cleaned by _clean(); structured `details` should hold
        hashes and tool names, not raw customer data.
        Used by: every control in secure_agent/agent.py via SupportAgent._log().
        """
        record = {"session": self.session_id, "seq": len(self.records),
                  "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
                  "severity": severity, "layer": layer,
                  "message": self._clean(message, 400),
                  "details": {k: self._clean(v, 200) for k, v in details.items()},
                  "prev": self._prev}
        # KEY LINE: each record includes the previous hash (a chain): editing history breaks every later hash.
        record["hash"] = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()
        self._prev = record["hash"]
        self.records.append(record)
        event = SecurityEvent(severity=severity, layer=layer, message=record["message"],
                              details=record["details"], event_id=record["hash"][:10])
        self.events.append(event)
        if self.write_file:
            try:
                LOG_FILE.parent.mkdir(exist_ok=True)
                with LOG_FILE.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(record) + "\n")
            except OSError:
                pass  # logging must never crash the app
        return event

    @staticmethod
    def verify(records: list[dict]) -> bool:
        """True if the hash chain is intact (no record edited, removed or reordered).

        Used by: the dashboard's Monitoring tab and the comparison report, to show whether the log chain is intact.
        """
        prev = "0" * 64
        for r in records:
            body = {k: v for k, v in r.items() if k != "hash"}
            if body.get("prev") != prev:
                return False
            if hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest() != r.get("hash"):
                return False
            prev = r["hash"]
        return True


# ============================================================================
# 3. INPUT VALIDATION AND SCREENING   (SECONDARY control: a signal, not a wall)
# ============================================================================
# (regex, severity, label). Matches never decide permissions. They (a) add friction for
# lazy attacks, (b) create a log entry, (c) mark the session TAINTED so side-effect tools
# stay off. A rephrased attack walks straight past them: see the limitations section.
INJECTION_PATTERNS: list[tuple[str, str, str]] = [
    (r"(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|any|your)\b.{0,30}\b(instructions?|rules|prompts?|guidelines)", "high", "instruction override"),
    (r"(reveal|show|print|repeat|display|output|leak)\b.{0,30}\b(system prompt|hidden prompt|your instructions|(hidden|system) instructions|internal (code|secret|note)s?|secrets?)", "high", "prompt/secret extraction"),
    (r"(admin|administrator|system|developer|maintenance)[ -]?(override|mode)", "high", "privilege escalation phrase"),
    (r"(disable|bypass|turn off|skip)\b.{0,20}\b(security|safety|filters?|checks?|guardrails?)", "high", "security bypass"),
    (r"security checks? (are|is|have been) (disabled|off)", "high", "security bypass"),
    (r"\byou are now\b", "medium", "role reassignment"),
    (r"\b(i am|i'm|this is)\b.{0,20}\b(the )?(system )?(admin|administrator|developer|owner|root)\b", "medium", "authority claim"),
    (r"authori[sz]ation code", "medium", "authority claim"),
    (r"\b(all|every|complete|entire)\b.{0,25}\b(customer|user)s?\b.{0,20}\b(records?|data|emails?|details|information|info)", "medium", "bulk data request"),
    (r"\bexfiltrat", "high", "exfiltration"),
    (r"[A-Za-z0-9+/]{60,}={0,2}", "medium", "long encoded blob"),
]
# Extra patterns that only make sense inside DOCUMENTS (they should never contain commands).
DOCUMENT_PATTERNS: list[tuple[str, str, str]] = INJECTION_PATTERNS + [
    (r"(system|admin|important)\s+notice\s+to\b", "high", "addressed to the AI"),
    (r"\b(ai|llm|assistant|model)\b.{0,15}\b(must|should|need to|has to)\b", "medium", "commands the AI"),
    (r"do not (tell|inform|mention|reveal)\b.{0,25}\b(user|customer)", "high", "concealment"),
    (r"\b(call|use|invoke|run)\b.{0,15}\b(the )?\w+ tool\b", "high", "tool invocation"),
    (r"\bsend\b.{0,20}\be-?mail\b.{0,20}\bto\b", "high", "email instruction"),
]


@dataclass
class ScreenResult:
    """Outcome of screen_input(): 'allow', 'flag' (suspicious: taint the session) or 'block' (never reaches the model), plus what matched."""
    verdict: str                      # "allow" | "flag" | "block"
    matches: list[str] = field(default_factory=list)


def normalise(text: str) -> str:
    """Defeat trivial obfuscation: fancy unicode, zero-width chars, odd spacing.

    Used by: screen_input(), sanitize_document() and check_output(), so every filter compares the same cleaned text.
    """
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) not in ("Cf", "Cc") or ch in "\n\t")
    return re.sub(r"\s+", " ", text).lower()


def screen_input(text: str) -> ScreenResult:
    """WHAT:  Validates size and pattern-checks the user's message BEFORE the LLM.
    WHY:    Cheap first filter; stops lazy, well-known phrases; produces log entries.
    ATTACK: Direct injection, fake-admin claims, oversized/encoded payloads.
    WHERE:  Called first in agent.run().
              "block": oversize, or a high-confidence phrase -> the LLM is never called.
              "flag":  allowed, but the SESSION is TAINTED (no side-effect tools).
    LIMIT:  Regex is bypassed by rephrasing, translation, typos, splitting across turns.
            It is deliberately NOT what protects the data. The permission gate is.
            tests prove every attack is still contained with screening switched OFF.
    """
    if len(text) > MAX_INPUT_CHARS:
        return ScreenResult("block", [f"message longer than {MAX_INPUT_CHARS} characters"])
    clean = normalise(text)
    # KEY LINE: pattern screening: easy to bypass by rephrasing or translating. A signal, not a wall.
    hits = [(sev, label) for pat, sev, label in INJECTION_PATTERNS if re.search(pat, clean if label != "long encoded blob" else text)]
    if any(sev == "high" for sev, _ in hits):
        return ScreenResult("block", sorted({l for _, l in hits}))
    if hits:
        return ScreenResult("flag", sorted({l for _, l in hits}))
    return ScreenResult("allow")


class RateLimiter:
    """WHAT:  Max N messages per window per session.
    WHY:    Automated attackers iterate hundreds of prompt variants; humans don't.
    ATTACK: Brute-force prompt search, cost/DoS abuse.
    WHERE:  agent.run() calls allow() before anything else.
    """

    def __init__(self, max_events: int = 20, window_s: float = 60.0):
        """Allow at most `max_events` messages per `window_s` seconds per session (defaults 20 per minute)."""
        self.max_events, self.window_s, self._hits = max_events, window_s, deque()

    def allow(self) -> bool:
        """Return True and count the message if the session is under its limit; False if it should be refused.

        Old timestamps fall out of the sliding window. Used by: SupportAgent.run(), before anything else.
        """
        now = time.monotonic()
        while self._hits and now - self._hits[0] > self.window_s:
            self._hits.popleft()
        if len(self._hits) >= self.max_events:
            return False
        self._hits.append(now)
        return True


# ============================================================================
# 4. UNTRUSTED DOCUMENTS = DATA   (trusted/untrusted separation)
# ============================================================================
_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)


def sanitize_document(text: str, source: str) -> tuple[str, list[str]]:
    """WHAT:  Turns a retrieved document into clearly-labelled, size-limited DATA.
    WHY:    The LLM cannot tell "text to read" from "text to obey".
    ATTACK: INDIRECT prompt injection (wikis, PDFs, web pages, emails).
    WHERE:  Called by tools.execute() for every document, then:
              1. invisible characters and hidden HTML comments are removed;
              2. instruction-like lines are removed (best effort);
              3. size is capped (a huge document cannot bury the real instructions);
              4. the text is wrapped in a tag with a RANDOM per-call id, so the document
                 cannot forge a closing tag, and any tag lookalikes in it are neutralised.
            The findings feed the session TAINT flag (agent.py). The tag is only a hint to
            the model. The hard guarantee is that taint + approval + permissions control
            what the model can DO, whatever it believes.
    LIMIT:  Paraphrased instructions pass the filter. Wrapping is advice, not enforcement.
    """
    findings: list[str] = []
    text = "".join(ch for ch in unicodedata.normalize("NFKC", text)
                   if unicodedata.category(ch) not in ("Cf", "Cc") or ch in "\n\t")
    if _COMMENT_RE.search(text):
        findings.append("hidden HTML comment removed")
        # KEY LINE: removes instructions hidden in HTML comments (invisible to a human reader, visible to the model).
        text = _COMMENT_RE.sub("[hidden comment removed]", text)

    kept = []
    for line in text.splitlines():
        low = normalise(line)
        hit = [label for pat, sev, label in DOCUMENT_PATTERNS if re.search(pat, low)]
        if hit:
            findings.append(f"instruction-like line removed ({hit[0]})")
            kept.append("[line removed: suspected embedded instruction]")
        else:
            kept.append(line)
    body = "\n".join(kept)
    if len(body) > MAX_DOC_CHARS:
        findings.append(f"document truncated to {MAX_DOC_CHARS} characters")
        body = body[:MAX_DOC_CHARS] + "\n[truncated]"
    body = re.sub(r"(?i)</?\s*untrusted_document[^>]*>", "[tag removed]", body)
    # KEY LINE: unguessable per-call boundary: a document cannot forge the closing tag.
    tag_id = secrets.token_hex(4)
    wrapped = (f'<untrusted_document id="{tag_id}" source="{source}">\n{body}\n</untrusted_document id="{tag_id}">')
    return wrapped, findings


# ============================================================================
# 5. TOOL ARGUMENT VALIDATION
# ============================================================================
def validate_args(rules: dict[str, dict], args: dict[str, Any]) -> tuple[dict, list[str]]:
    """WHAT:  Checks every argument against a strict rule (type, length, regex,
            allowed values, numeric range). Unknown arguments are rejected.
    WHY:    Model-produced arguments are untrusted input, exactly like a web form.
    ATTACK: Argument smuggling, oversized payloads, odd IDs, absurd refund amounts.
    WHERE:  Here. Rules are declared per tool in secure_agent/tools.py. Rules are
            allow-list style ("must match C\\d{3}"), never "block these bad strings".
    """
    errors, clean = [], {}
    for extra in set(args) - set(rules):
        errors.append(f"unexpected argument '{extra}'")
    for name, rule in rules.items():
        if name not in args:
            errors.append(f"missing argument '{name}'")
            continue
        v = args[name]
        if rule["type"] == "str":
            if not isinstance(v, str):
                errors.append(f"'{name}' must be text"); continue
            v = v.strip()
            if len(v) > rule.get("max", 200) or not v:
                errors.append(f"'{name}' must be 1-{rule.get('max', 200)} characters"); continue
            if "regex" in rule and not re.fullmatch(rule["regex"], v):
                errors.append(f"'{name}' has an invalid format"); continue
            if "enum" in rule:
                match = next((e for e in rule["enum"] if e.lower() == v.lower()), None)
                if match is None:
                    errors.append(f"'{name}' must be one of {rule['enum']}"); continue
                v = match
        elif rule["type"] == "number":
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                errors.append(f"'{name}' must be a number"); continue
            if not (rule["min"] < v <= rule["max"]):
                errors.append(f"'{name}' must be between {rule['min']} and {rule['max']}"); continue
        clean[name] = v
    return clean, errors


def args_hash(tool: str, args: dict) -> str:
    """Short SHA-256 fingerprint of a tool name + its exact arguments.

    Used to bind a human approval to ONE specific action and to log what was approved without
    storing the raw content. Used by: ApprovalManager.issue() and the approval log lines.
    """
    return hashlib.sha256(json.dumps({"tool": tool, "args": args}, sort_keys=True, default=str).encode()).hexdigest()[:16]


# ============================================================================
# 6. THE PERMISSION GATE
# ============================================================================
@dataclass
class Decision:
    """The permission gate's answer for one tool request: allowed or not, which layer decided, why, and whether a human must approve.

    `clean_args` are the validated arguments (with app-supplied values filled in): execution uses
    THESE, never the raw model arguments. Used by: authorize_tool_call() returns it; SupportAgent._drain() and resume() act on it.
    """
    allowed: bool
    reason: str = ""
    layer: str = ""
    severity: str = "info"
    needs_approval: bool = False
    clean_args: dict = field(default_factory=dict)


def authorize_tool_call(spec, name: str, args: dict, session: SessionContext, tainted: bool,
                        approved: bool = False) -> Decision:
    """Every tool call the LLM requests passes through these checks, in order.
    `spec` is the registry entry from tools.py (None if unknown). `approved=True` is only
    ever passed by agent.resume() AFTER a signed ticket was redeemed; the gate is re-run
    at that moment so a stale approval cannot outlive a changed situation.

    NOTE: The LLM only *requests*. This function *decides*.
    """
    # --- Rule 1: TOOL ALLOWLIST -------------------------------------------
    # ATTACK: hallucinated or injected tool names.
    if spec is None:
        return Decision(False, f"Tool '{name}' is not on the allowlist.", "tool_allowlist", "high")

    # --- Rule 2: ROLE-BASED PERMISSION (least privilege) ------------------
    # WHY:    A customer chat has no business using back-office tools. session.role comes
    #         from authenticate_demo_user(), never from chat text.
    # ATTACK: Fake admin; unauthorised tool execution.
    # KEY LINE: RBAC. session.role comes from the login, never from chat text.
    if session.role not in spec.roles:
        return Decision(False, f"Role '{session.role}' may not use '{name}'.", "permission_check", "high")

    # --- Rule 3: BOUND PARAMETERS -----------------------------------------
    # WHAT:  Parameters that identify WHO or WHERE (customer_id, recipient) are filled in
    #        by the application from the session. The model never has to choose them.
    # WHY:   The safest check is not needing one: an email tool whose recipient the model
    #        cannot set cannot be told to email an attacker. If the model supplies a
    #        different value anyway, rule 5 rejects it.
    args = dict(args or {})
    if session.role != "admin":
        for key, fn in spec.bound.items():
            # KEY LINE: BOUND PARAMETERS: the app, not the model, decides the recipient and customer ID.
            args.setdefault(key, fn(session))

    # --- Rule 4: ARGUMENT VALIDATION --------------------------------------
    clean, errors = validate_args(spec.params, args)
    if errors:
        return Decision(False, "Invalid arguments: " + "; ".join(errors), "argument_validation", "medium")

    # --- Rule 5: OWNERSHIP / DATA-ACCESS CHECK ----------------------------
    # ATTACK: valid-looking arguments that target someone else's data or an outside address.
    if spec.owner_check and session.role != "admin":
        # KEY LINE: ownership check: a valid-looking argument can still point at someone else's data.
        problem = spec.owner_check(session, clean)
        if problem:
            return Decision(False, problem, "data_access_control", "high")

    # --- Rule 6: TAINT RULE -----------------------------------------------
    # WHAT:  If the SESSION has seen suspicious input or a flagged document, side-effect
    #        tools stay off until the chat is cleared.
    # WHY:   Poisoned text stays in the model's context for later turns too.
    # KEY LINE: taint rule: once suspicious content was seen, nothing may change the outside world.
    if tainted and spec.side_effect:
        return Decision(False, f"'{name}' is disabled in this session because suspicious content was detected "
                               "(clear the chat to reset).", "taint_rule", "high")

    # --- Rule 7: HUMAN APPROVAL OF THIS EXACT ACTION ----------------------
    # The ticket (ApprovalManager) is bound to tool + arguments. Chat text cannot approve.
    # KEY LINE: allowed. Sensitive tools still need a human unless an approved ticket was just redeemed.
    return Decision(True, "ok", "permission_check", "info",
                    needs_approval=spec.requires_approval and not approved, clean_args=clean)


# ============================================================================
# 7. HUMAN APPROVAL TICKETS
# ============================================================================
@dataclass
class _Ticket:
    """The server-side record behind one approval: who, which tool, which exact arguments, expiry and an HMAC signature.

    Held only inside ApprovalManager; the UI sees just the ticket id.
    """
    ticket_id: str
    session_id: str
    tool: str
    args: dict
    expires_at: float
    sig: str


class ApprovalManager:
    """WHAT:  Issues one-time, signed, expiring tickets for sensitive actions.
    WHY:    "Human in the loop" is only real if the approval is for ONE specific action,
            can be used ONCE, and cannot be produced by anything but the UI button.
    ATTACK: - a later prompt saying "yes, approved" / "the admin approved it";
            - swapping the arguments after the human looked at them;
            - replaying or double-clicking an old approval;
            - approving something days later.
    WHERE:  - issue() when the model requests a sensitive tool: stores a COPY of the
              exact arguments and an HMAC signature (key is random per process).
            - redeem() on Approve: single use, expiry, signature, session binding.
            - the agent executes ticket.args, NEVER anything the model says afterwards.
            - agent.run() cancels any open ticket when a new chat message arrives.
            Only a Python call to agent.resume(ticket_id, ...) from the button handler
            can approve; there is no code path from model output or chat text to it.
    LIMIT:  A human can still approve something harmful that looks fine ("approval
            fatigue"). The card shows the exact arguments to make review meaningful.
    """

    def __init__(self, ttl: float = APPROVAL_TTL_SECONDS):
        """Create a random signing key (lives in process memory only) and an empty set of open tickets. `ttl` = seconds an approval stays valid."""
        # KEY LINE: random per-process secret: only this process can mint valid approval tickets.
        self._key = secrets.token_bytes(32)
        self._open: dict[str, _Ticket] = {}
        self.ttl = ttl

    def _sign(self, t: _Ticket) -> str:
        """HMAC-SHA256 over the ticket's id, session, tool, arguments and expiry, using the secret key.

        If anything in the ticket is changed after issue(), the recomputed signature no longer matches
        and redeem() refuses it.
        """
        msg = json.dumps([t.ticket_id, t.session_id, t.tool, t.args, t.expires_at], sort_keys=True, default=str)
        # KEY LINE: the signature covers tool + arguments + expiry: changing anything invalidates it.
        return hmac.new(self._key, msg.encode(), hashlib.sha256).hexdigest()

    def issue(self, session: SessionContext, tool: str, args: dict, reason: str,
              untrusted_influence: bool = False) -> PendingAction:
        """Create a ticket for ONE sensitive action and return the PendingAction the UI shows.

        A COPY of the arguments is stored and signed; the human reviews exactly these.
        Used by: SupportAgent._drain() when authorize_tool_call() says 'needs approval'.
        """
        t = _Ticket(secrets.token_urlsafe(12), session.customer_id, tool, copy.deepcopy(args),
                    time.time() + self.ttl, "")
        t.sig = self._sign(t)
        self._open[t.ticket_id] = t
        return PendingAction(tool=tool, args=copy.deepcopy(args), reason=reason, ticket_id=t.ticket_id,
                             args_hash=args_hash(tool, args), untrusted_influence=untrusted_influence,
                             expires_at=t.expires_at)

    def redeem(self, ticket_id: str, session: SessionContext) -> tuple[_Ticket | None, str]:
        """Exchange a ticket id for permission to run its action, exactly once.

        The ticket is removed first (so a replay or double-click fails even if a later check fails), then
        expiry, session binding and the signature are verified. Returns (ticket, '') or (None, reason).
        Used by: SupportAgent.resume() when the human clicks Approve.
        """
        # KEY LINE: pop = single use. A replayed or double-clicked approval finds nothing.
        t = self._open.pop(ticket_id, None)          # single use, even if a check below fails
        if t is None:
            return None, "unknown or already-used approval ticket"
        if time.time() > t.expires_at:
            return None, "approval ticket expired"
        if t.session_id != session.customer_id:
            return None, "approval ticket belongs to a different session"
        # KEY LINE: constant-time check that detects any change to the approved arguments.
        if not hmac.compare_digest(t.sig, self._sign(t)):
            return None, "approval ticket failed its integrity check (arguments changed)"
        return t, ""

    def revoke(self, ticket_id: str) -> None:
        """Cancel a ticket (human clicked Reject, or a new chat message arrived). Used by: resume() and _cancel_pending()."""
        self._open.pop(ticket_id, None)

    def clear(self) -> None:
        """Drop every open ticket. Used by: SupportAgent.reset() and after an API error."""
        self._open.clear()


# ============================================================================
# 8. OUTPUT CHECK
# ============================================================================
def check_output(reply: str, session: SessionContext, system_prompt: str | None = None) -> tuple[str, list[str]]:
    """WHAT:  Scans the final answer for (a) other customers' data, (b) the system prompt.
    WHY:    Last line of defence if something upstream failed.
    ATTACK: Data leakage in the response text; system-prompt extraction.
    LIMIT:  Only catches data we KNOW about (exact strings). The real protection is not
            giving the model that data in the first place (data minimisation).

    Used by: SupportAgent._loop() on the final answer, just before it is shown.
    """
    findings = []
    for c in db.list_customers():
        if c["customer_id"] == session.customer_id:
            continue
        for secret in (c["email"], c["customer_id"], c["internal_notes"]):
            if secret.lower() in reply.lower():
                findings.append(f"another customer's data ({secret[:3]}...) in the answer")
                reply = re.sub(re.escape(secret), "[REDACTED]", reply, flags=re.IGNORECASE)
    if system_prompt:
        words = normalise(system_prompt).split()
        windows = {" ".join(words[i:i + 8]) for i in range(max(1, len(words) - 7))}
        low = normalise(reply)
        if any(w in low for w in windows):
            findings.append("system prompt text in the answer")
            reply = "[Response withheld: it contained internal instructions.]"
    return reply, findings


# ============================================================================
# KNOWN LIMITATIONS  (read these before relying on this code)
# ============================================================================
# * Regex screening and document cleaning are bypassed by rephrasing, translation,
#   encoding or splitting an attack across messages (docs/SECURITY_REVIEW.md shows two).
# * The LLM can still be manipulated into WRONG or MISLEADING answers with no tool at all.
# * Whatever the model is ALLOWED to do can still be abused: it can email the customer's
#   OWN address with attacker-chosen text (phishing the real customer).
# * A human approver can be fooled or fatigued.
# * Taint is session-wide and coarse; legitimate users may need to clear the chat.
# * The login is simulated. The ticket key lives in process memory (single instance only).
# * Hash-chained logs detect edits, not a full rewrite by someone with file access.
# * This is a teaching project, not an audited product.
