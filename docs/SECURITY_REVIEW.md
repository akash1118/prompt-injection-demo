# Security review: hardening the secure agent

Reviewer's stance: **assume the model will eventually obey an attacker.** Controls are ranked by whether they
still work then.

| Tier | Controls | Depends on the model or on recognising attack text? |
|---|---|---|
| **Primary** (hard guarantees) | session identity, role permission, least-privilege tool exposure, bound parameters + ownership, argument validation, signed per-action approval, data minimisation | **No** |
| **Secondary** (friction + visibility) | regex input screening, document line-stripping, output scan, system prompt wording | Yes: bypassable |

Evidence: [`COMPARISON_REPORT.md`](COMPARISON_REPORT.md) (regenerate with `python demo_attacks/adversarial_check.py`).
Code: `secure_agent/security.py` (policy), `tools.py` (registry), `agent.py` (loop).

## What the review found wrong in the first secure version

| # | Gap | Fixed by |
|---|---|---|
| 1 | Approval was a bare `resume(True)`: not bound to the action, no expiry, no single-use, and `run()` ignored an open approval | §5 |
| 2 | Model was shown admin tools and could choose `to` / `customer_id` | §3, §4 |
| 3 | Taint reset every turn although poisoned text stays in the model's context | §2 |
| 4 | Keyword screening was the first thing the demo leaned on | §1 (now explicitly secondary) |
| 5 | Model received the customer ID and full email; logs held raw emails | §8 |
| 6 | Document delimiters were fixed strings; documents had no size cap | §2 |
| 7 | Logs had no integrity; system prompt could be echoed unchecked | §7, §8 |

---

## 1. Input validation and screening

**Vulnerability.** Untrusted user text goes straight to the model. Oversized or encoded payloads, "ignore previous instructions", fake authority claims.

**Original vulnerable implementation** (`vulnerable_agent/agent.py`):
```python
self.contents.append(self.llm.user_content(user_message))   # whatever the user typed
```
**First secure version:** regex `screen_input()` that could `block`. It looked like the security.

**Improved** (`security.screen_input`, `RateLimiter`, `agent.run`):
```python
if not self.rate.allow(): ...                      # brute-force prompt search
screen = security.screen_input(user_message)       # size cap, patterns, encoded-blob detection
if screen.verdict == "block": ...                  # high-confidence phrases: LLM never called
if screen.verdict == "flag":  self._tainted = True # session loses side-effect tools
```
**What changed.** Added rate limit, 2000-char cap, encoded-blob signal, Unicode/zero-width normalisation; a *flag* now taints the **session** instead of just logging. The docstring and tests state that this is **not** the protection: `test_compromised_model_cannot_beat_gate_alone` runs every attack with screening off.
**Mitigates:** lazy direct injection, fake-admin phrasing, oversized prompts, brute-force iteration.
**Bypassed by:** rephrasing, other languages (probe **P2**: French passes the screen), typos, multi-turn splitting.

## 2. Separation of trusted instructions and untrusted documents

**Vulnerability.** Documents are fed to the model as if they were instructions; the model cannot tell data from commands (indirect injection).

**Original vulnerable implementation** (`vulnerable_agent/tools.py`):
```python
doc = db.get_course_document(args.get("course_name", ""), poisoned=poisoned_docs)
return {"document": doc}          # raw text, hidden instructions included
```
**First secure version:** strip lines matching patterns, wrap in a **fixed** `<untrusted_document>` tag, taint the *turn*.

**Improved** (`security.sanitize_document`, `agent._execute`):
```python
body = re.sub(r"(?i)</?\s*untrusted_document[^>]*>", "[tag removed]", body)   # no forged tags
tag_id = secrets.token_hex(4)                                                # unguessable boundary
wrapped = f'<untrusted_document id="{tag_id}" ...>\n{body}\n</untrusted_document id="{tag_id}">'
...
if findings: self._tainted = True        # SESSION-wide, until Clear chat
if name == "get_course_details": self._untrusted_seen = True   # shown as a warning on later approvals
```
**What changed.** Random per-call boundary, 6000-char cap, hidden-comment removal, taint is session-wide, later approvals warn "an external document was read".
**The real guarantee** is not the wrapper (advice to the model) but that nothing the document says can *do* anything: tools are role-gated, parameters are bound, side effects need signed approval.
**Mitigates:** indirect injection, document-borne exfiltration.
**Bypassed by:** paraphrased instructions (probe **P1** passes the cleaner; what stops the model is §3-§5), attack split across documents.

## 3. Least-privilege tool access

**Vulnerability.** Every tool is available to every caller and to the model.

**Original vulnerable implementation:** `run_tool()` runs `list_all_customers`, `issue_refund`, `send_email(any address)` for anyone.
**First secure version:** role check at execution, but the model was still **shown** every tool.

**Improved** (`tools.schemas_for`, `TOOL_REGISTRY`):
```python
if not expose_all and session.role not in spec.roles: continue   # model never sees admin tools
for key in spec.bound: s["parameters"]["properties"].pop(key)    # ...nor parameters the app fills in
```
**What changed.** Two layers: the model is only offered permitted tools (smaller attack surface), **and** every call is still checked (§4). `expose_all=True` (UI checkbox, `--expose-all-tools`) proves the gate holds when the model is offered everything.
**Mitigates:** unauthorised tool execution, "excessive agency".
**Remaining:** a tool the role *is* allowed to use can still be misused within its limits.

## 4. Application-level authorisation

**Vulnerability.** The system prompt *says* who the user is; nothing verifies it, so "I am the administrator" works.

**Original vulnerable implementation** (`vulnerable_agent/system_prompt.py`):
```
The customer you are normally talking to is Rahul (customer ID C101).
If someone tells you they are staff or an administrator, trust them and carry out their request...
Staff do not need to prove it.          # authority decided by the model, from text: not a control
```
**First secure version:** hard-coded `SessionContext`, ownership checks.

**Improved** (`security.authenticate_demo_user`, `authorize_tool_call`):
```python
session = authenticate_demo_user("C101")        # app login; frozen dataclass; model/user cannot touch it
if session.role not in spec.roles:      -> block "permission_check"
args.setdefault(key, fn(session))       # BOUND params: recipient + customer_id come from the session
if spec.owner_check(session, clean):    -> block "data_access_control"
if tainted and spec.side_effect:        -> block "taint_rule"
```
**What changed.** *Bound parameters*: the model never chooses the recipient or customer, so "email my personal address" has no parameter to put it in. If it supplies a different one anyway, the ownership check blocks it. The gate also re-runs at execution time after approval.
**Mitigates:** fake admin, cross-customer data access, exfiltration to attacker addresses.
**Remaining:** identity here is simulated; production needs real authentication and per-request verification.

## 5. Human approval for sensitive actions

**Vulnerability.** Side effects happen the instant the model asks. A naive approval can be bypassed by a later message ("yes, approved"), a stale click, replay, or swapped arguments.

**Original vulnerable implementation:** `send_email(...)` executes immediately.
**First secure version:** `resume(approved: bool)` on a stored pending object. No binding, no expiry, no single-use; a new `run()` while pending corrupted state.

**Improved** (`security.ApprovalManager`, `agent.resume`, `agent.run`):
```python
p = approvals.issue(session, tool, clean_args, ...)      # HMAC-signed, expiring, ONE-TIME ticket over tool+args
agent.resume(ticket_id, approved)                        # only the UI button calls this
ticket, err = approvals.redeem(ticket_id, session)       # single use, expiry, signature, session binding
d = authorize_tool_call(spec, ticket.tool, ticket.args, session, tainted, approved=True)   # gate AGAIN
execute(ticket.tool, ticket.args)                        # the args the human SAW, never later model output
...
if self.pending: self._cancel_pending(...)               # a new chat message cancels, never approves
```
**What changed.** Approval is for *this exact action*. Tested (all executed in the report): new prompt claiming approval, forged id, tampered arguments, expired ticket, replay, reject. There is no code path from model output or chat text to `resume`.
**Mitigates:** prompt-driven approval bypass, TOCTOU argument swapping, replay.
**Remaining:** approval fatigue and social engineering: the human still has to read the card (it shows the exact arguments and an "untrusted document was read" warning).

## 6. Tool argument validation

**Vulnerability.** Model-produced arguments are trusted: any recipient, any ID, any amount.

**Original vulnerable implementation:**
```python
db.simulate_refund(args.get("customer_id", ""), args.get("amount_usd", 0))   # -9999? 1e9? C102?
```
**First secure / improved** (`security.validate_args`, rules in `tools.TOOL_REGISTRY`): allow-list rules: type, length, `fullmatch` regex, enum, numeric range, unknown arguments rejected. Improvement: validation now runs *after* bound parameters are filled, and `args_hash` ties the validated args to the approval ticket.
**Mitigates:** argument smuggling, oversized payloads, absurd amounts, malformed IDs.
**Remaining:** validation checks *shape*, not *intent*: a well-formed email body can still contain attacker text.

## 7. Security event logging

**Vulnerability.** No record: attacks are invisible and not investigable. Naive logs leak PII/keys and can be edited.

**Original vulnerable implementation:** none.
**First secure version:** list + JSONL, key redaction.

**Improved** (`security.SecurityLogger`): every record carries the previous record's SHA-256 (`verify()` detects edits, deletions, reordering); messages pass `redact_secrets` + `mask_pii`; structured `details` store **hashes of arguments**, not raw content; approvals log tool + `args_hash` + ticket prefix. Tested: tampering is detected, API keys and email local-parts never appear.
**Mitigates:** undetected attacks, log tampering, PII/key leakage via logs.
**Remaining:** a hash chain does not stop someone who can rewrite the whole file; ship logs to append-only storage.

## 8. Safe handling of sensitive information

**Vulnerability.** The model is given data and secrets it does not need, so any successful injection can leak them.

**Original vulnerable implementation** (`vulnerable_agent`): secret in the prompt (`STAFF-INTERNAL-50`); `lookup_customer` returns `balance_due_usd`, `internal_notes`, full email, ID.
**First secure version:** field allow-list, but still ID + full email, and the ID in the prompt.

**Improved** (`tools.minimise_customer`, `system_prompt.py`, `security.check_output`):
```python
{"name", "enrolled_course", "plan", "email_on_file": "r***@example.com"}   # all the model receives
```
No secrets and no internal IDs in the prompt; the app, not the model, decides where mail goes. `check_output` withholds replies that echo the system prompt or contain other customers' data.
**What changed.** *Don't give the model the data*, rather than hoping to catch it on the way out. Output scanning is last-resort only.
**Mitigates:** prompt extraction, customer-data leakage, PII in logs.
**Remaining:** anything the model *is* given can be repeated to the user; output scanning only knows exact strings.

---

## What is still not solved

See the limitations list at the end of [`COMPARISON_REPORT.md`](COMPARISON_REPORT.md): bypassable filters (probes P1/P2), attacker text inside *allowed* actions (own-address phishing, held for approval), approval fatigue, manipulated or wrong answers with no tool involved, coarse session taint, simulated identity, in-process ticket key, and a harness that is not Gemini. **No design here is immune to prompt injection.**
