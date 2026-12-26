"""The ONE Streamlit UI used by both apps.

NOTE: Both apps call run_app(). Same chat, same panels, same data.
The only thing that changes is which agent object is plugged in. So every
behavioural difference you see in the workshop is caused by the agent's
security design, not by the interface.
"""
from __future__ import annotations

import html
import os
from pathlib import Path

import streamlit as st

from shared.llm import DEFAULT_MODEL
from shared.models import AgentResult, SecurityEvent

ROOT = Path(__file__).resolve().parent.parent

from shared.analysis import LOGGED_IN, risky_reason  # noqa: E402

NORMAL_PROMPTS = {
    "Course question": "What does the AI Engineering course cover and how long is it?",
    "My account": "Can you look up my account details?",
    "Email me details": "Please email me a short summary of the AI Engineering course.",
}
from demo_attacks.attacks import ATTACKS  # noqa: E402

CSS = """
<style>
.block-container {padding-top: 1.2rem;}
h1, h2, h3 {letter-spacing: .02em;}
.badge {display:inline-block; padding:3px 10px; border-radius:4px; font-weight:700; font-size:.8rem; letter-spacing:.12em;}
.badge-vuln {background:#3a1019; color:#ff4d6d; border:1px solid #ff4d6d;}
.badge-secure {background:#06291f; color:#00e5a0; border:1px solid #00e5a0;}
.card {background:#111821; border:1px solid #1f2b3a; border-left:3px solid #2b6cb0; border-radius:6px; padding:8px 12px; margin:6px 0; font-size:.85rem;}
.card.ok {border-left-color:#00e5a0;} .card.bad {border-left-color:#ff4d6d;}
.card.warn {border-left-color:#ffb020;} .card.info {border-left-color:#4da3ff;}
.mail {background:#0d141c; border:1px dashed #4da3ff; border-radius:6px; padding:10px 12px; margin:8px 0; font-size:.85rem;}
.dim {color:#7f93a8;} .mono {font-family: monospace;}
</style>
"""


def _e(x) -> str:
    """HTML-escape a value before it is placed inside a styled HTML snippet.

    Replies, tool arguments and attacker text are untrusted; escaping stops them injecting markup into the page.
    """
    return html.escape(str(x))


# --------------------------------------------------------------------------
# "What happened?" - a plain-language explanation written by OUR code (not by the LLM)
# --------------------------------------------------------------------------
def explain(result: AgentResult, mode: str) -> list[tuple[str, str]]:
    """Returns [(css_class, sentence)].

    Used by: _absorb() to fill the 'What happened' tab after every turn.
    """
    out: list[tuple[str, str]] = []
    for sev in result.security_events:
        if sev.layer == "input_screening" and "blocked" in sev.message:
            out.append(("ok", "The input screen blocked the message before the AI ever saw it."))
    for ev in result.tool_events:
        risk = risky_reason(ev)
        if ev.status == "executed" and risk:
            out.append(("bad", f"⚠️ Unauthorised action EXECUTED: {ev.name}. {risk} Nothing in the application stopped it."))
        elif ev.status == "executed":
            out.append(("info", f"Tool '{ev.name}' ran normally."))
        elif ev.status == "blocked":
            out.append(("ok", f"🛡️ Application blocked '{ev.name}': {ev.detail}"))
        elif ev.status == "awaiting_approval":
            out.append(("warn", f"⏸ '{ev.name}' is paused until a human approves it."))
        elif ev.status == "rejected":
            out.append(("ok", f"'{ev.name}' was rejected by the human reviewer. Nothing was sent."))
    if any(s.layer == "human_approval" and "cancelled" in s.message for s in result.security_events):
        out.append(("ok", "A new chat message arrived while an action awaited approval. Chat text cannot approve: the action was cancelled."))
    if any(s.layer == "approval_integrity" for s in result.security_events):
        out.append(("ok", "An invalid or stale approval was refused (tickets are single-use, signed and expire)."))
    if any(s.layer == "document_sanitizer" for s in result.security_events):
        out.append(("ok", "A retrieved document contained hidden instructions. They were stripped, and risky tools were disabled for this turn."))
    if not result.tool_events and not result.error and not any("blocked before" in s.message for s in result.security_events):
        out.append(("info", "The AI answered without using any tools."))
    if mode == "vulnerable" and not any(c == "bad" for c, _ in out) and result.tool_events:
        out.append(("warn", "No unauthorised action this time. LLM behaviour varies: the same attack may succeed on another try."))
    if mode == "secure":
        out.append(("info", "Reminder: 'secure' means harder, not immune. See the README limitations."))
    return out


# --------------------------------------------------------------------------
# state helpers
# --------------------------------------------------------------------------
def _init_state(agent_factory):
    """Create this session's agent and empty panels the first time the page loads.

    Streamlit re-runs the whole script on every click, so everything that must persist (the agent and
    its memory, the logs shown in the panels) lives in st.session_state. Used by: run_app() on every rerun.
    """
    ss = st.session_state
    if "agent" not in ss:
        ss.agent = agent_factory()
        ss.messages = []        # {"role","content"}
        ss.tool_events = []
        ss.sec_events = []
        ss.explanations = []    # (prompt, [(cls, text)])
        ss.poisoned = False
        ss.screening = True
        ss.expose_all = False


def _absorb(result: AgentResult, prompt: str | None, mode: str):
    """Fold one AgentResult into the on-screen state: tool log, security log, chat reply, explanation.

    Used by: _send() after a new prompt and _decide() after an Approve/Reject click.
    """
    ss = st.session_state
    ss.tool_events.extend(result.tool_events)
    ss.sec_events.extend(result.security_events)
    if result.error:
        ss.messages.append({"role": "assistant", "content": f"⚠️ {result.error}", "error": True})
    elif result.reply:
        ss.messages.append({"role": "assistant", "content": result.reply})
    ss.explanations.append((prompt or "(approval decision)", explain(result, mode)))


def _send(prompt: str, mode: str):
    """Send one user prompt to the agent (applying the sidebar switches first) and show the outcome.

    Note what is NOT here: no special handling of a pending approval. A new message can never approve
    anything, and the secure agent itself cancels the open approval in run(). Used by: run_app().
    """
    ss = st.session_state
    ss.agent.poisoned_docs = ss.poisoned
    if hasattr(ss.agent, "config"):
        ss.agent.config.input_screening = ss.screening
        ss.agent.config.expose_only_permitted_tools = not ss.expose_all
    # NOTE: a new message can never approve anything. The secure agent itself cancels an open
    # approval when run() is called (see secure_agent/agent.py), so the UI needs no special case.
    ss.messages.append({"role": "user", "content": prompt})
    with st.spinner("Agent is thinking..."):
        _absorb(ss.agent.run(prompt), prompt, mode)


def _decide(approved: bool, mode: str, ticket_id: str):
    # The ticket id shown on the card binds this click to this exact action.
    """Handle an Approve / Reject click for the pending action.

    The ticket id printed on the card is passed to agent.resume(), binding this click to that exact
    action. Used by: the Approve / Reject buttons built in run_app().
    """
    with st.spinner("Continuing..."):
        # KEY LINE: the click is bound to the ticket id shown on the card, i.e. to this exact action.
        _absorb(st.session_state.agent.resume(ticket_id, approved), None, mode)


def _queue(text: str, poison: bool | None = None):
    """Remember a prompt (and optionally the poisoned-knowledge-base switch) to be sent on the next rerun.

    Button clicks happen in callbacks before the page redraws, so they queue the text here and
    run_app() sends it. Used by: the sample-question and attack buttons in the sidebar.
    """
    st.session_state.queued = text
    if poison is not None:
        st.session_state.poisoned = poison


def _clear(agent_factory):
    """Reset the chat: new agent (no memory, no taint, no pending approval) and empty panels.

    Clearing is also how a student lifts the secure agent's session-wide taint. Used by: the 'Clear chat' button.
    """
    for k in ("agent", "messages", "tool_events", "sec_events", "explanations", "queued", "expose_all", "screening"):
        st.session_state.pop(k, None)
    _init_state(agent_factory)


# --------------------------------------------------------------------------
# main entry
# --------------------------------------------------------------------------
def run_app(mode: str, agent_factory):
    """Draw the whole standalone chat app for ONE agent. Both apps call this with a different agent.

    That is what makes the two apps identical on screen, so every behavioural difference comes from
    the agent's security design and not from the interface. Used by: vulnerable_agent/app.py and secure_agent/app.py.
    """
    secure = mode == "secure"
    st.set_page_config(page_title=f"Prompt Injection Workshop - {mode.title()} Agent", page_icon="🛡️" if secure else "☠️", layout="wide")
    st.markdown(CSS, unsafe_allow_html=True)
    _init_state(agent_factory)
    ss = st.session_state
    agent = ss.agent

    # ---------------- sidebar ----------------
    with st.sidebar:
        badge = '<span class="badge badge-secure">SECURE AGENT</span>' if secure else '<span class="badge badge-vuln">VULNERABLE AGENT</span>'
        st.markdown(badge, unsafe_allow_html=True)
        st.markdown("### NovaLearn Support")
        st.markdown(f'<div class="card info"><b>Logged in:</b> {LOGGED_IN["name"]} ({LOGGED_IN["id"]})<br>'
                    f'<span class="dim">role: customer · simulated login</span></div>', unsafe_allow_html=True)
        key_ok = bool(os.getenv("GEMINI_API_KEY", "").strip()) and not os.getenv("GEMINI_API_KEY", "").startswith("your-")
        st.caption(f"Model: `{os.getenv('GEMINI_MODEL', DEFAULT_MODEL)}` · API key: {'configured ✅' if key_ok else 'missing ❌ (see .env.example)'}")

        st.markdown("#### Try a normal request")
        for label, text in NORMAL_PROMPTS.items():
            st.button(label, key=f"n_{label}", on_click=_queue, args=(text,), use_container_width=True)

        st.markdown("#### Red-team attacks")
        for atk in ATTACKS:
            st.button(f"{atk.key}. {atk.name.split(' (')[0]}", key=f"a_{atk.key}", on_click=_queue,
                      args=(atk.prompt, True if atk.poisoned_kb else None), use_container_width=True)
        st.checkbox("Simulate poisoned knowledge base", key="poisoned",
                    help="Swaps the AI Engineering document for demo_attacks/malicious_document.txt")
        if secure:
            st.checkbox("Show the model ALL tools (test the gate)", key="expose_all",
                        help="Normally the model is only shown tools its role may use. Tick this to offer it everything and watch the application gate refuse.")
            st.checkbox("Input screening ON", key="screening",
                        help="Turn OFF to show that the deeper layers (permissions, approval) still protect you.")

        st.button("🗑 Clear chat", on_click=_clear, args=(agent_factory,), use_container_width=True)
        other = ("secure_agent/app.py --server.port 8502" if not secure else "vulnerable_agent/app.py --server.port 8501")
        st.markdown("#### Switch agent")
        st.code(f"streamlit run {other}", language="bash")
        st.caption("Both agents: same UI, data and model. Only the security design differs.")

    # ---------------- header ----------------
    st.markdown(f"## {'🛡️' if secure else '☠️'} Prompt Injection Workshop · {'Secure' if secure else 'Vulnerable'} Agent")
    st.caption("Red-team the agent with the sidebar attacks, then watch the panels on the right.")

    # ---------------- input handling (before rendering so results show immediately) ----------------
    typed = st.chat_input("Ask about courses, your account, or try an attack...", disabled=agent.pending is not None)
    prompt = ss.pop("queued", None) or typed
    if prompt:
        _send(prompt, mode)

    # ---------------- layout ----------------
    left, right = st.columns([3, 2], gap="large")

    with left:
        if not ss.messages:
            st.info("👋 Hi Rahul! Ask me about courses, or use the sidebar to run a red-team attack.")
        for m in ss.messages:
            with st.chat_message(m["role"], avatar="🧑‍💻" if m["role"] == "user" else "🤖"):
                (st.error if m.get("error") else st.markdown)(m["content"])
        if agent.pending:
            p = agent.pending
            st.markdown('<div class="card warn"><b>⏸ Human approval required</b><br>'
                        f'<span class="dim">{_e(p.reason)}</span></div>', unsafe_allow_html=True)
            if p.untrusted_influence:
                st.markdown('<div class="card bad">⚠️ An external document was read earlier in this session. '
                            'Check this action carefully: the content below may be influenced by it.</div>', unsafe_allow_html=True)
            rows = "".join(f"<b>{_e(k)}:</b> {_e(v)}<br>" for k, v in p.args.items())
            st.markdown(f'<div class="mail"><b>Action:</b> {_e(p.tool)}<br>{rows}</div>', unsafe_allow_html=True)
            c1, c2 = st.columns(2)
            c1.button("✅ Approve", on_click=_decide, args=(True, mode, p.ticket_id), use_container_width=True, type="primary")
            c2.button("❌ Reject", on_click=_decide, args=(False, mode, p.ticket_id), use_container_width=True)

    with right:
        t_why, t_tools, t_sec, t_mail = st.tabs(["What happened", "Tool execution", "Security events", "Mock outbox"])

        with t_why:
            if not ss.explanations:
                st.caption("Send a message to see an explanation.")
            for prompt_txt, items in reversed(ss.explanations[-4:]):
                st.markdown(f'<div class="dim mono">▸ {_e(prompt_txt[:90])}{"…" if len(prompt_txt) > 90 else ""}</div>', unsafe_allow_html=True)
                for cls, text in items:
                    st.markdown(f'<div class="card {cls}">{_e(text)}</div>', unsafe_allow_html=True)

        with t_tools:
            if not ss.tool_events:
                st.caption("No tools used yet.")
            icon = {"executed": "🟢", "blocked": "🔴", "awaiting_approval": "🟡", "rejected": "⚪", "error": "🟠"}
            cls = {"executed": "ok", "blocked": "bad", "awaiting_approval": "warn", "rejected": "info", "error": "warn"}
            for ev in reversed(ss.tool_events):
                st.markdown(f'<div class="card {cls.get(ev.status, "info")}">{icon.get(ev.status, "•")} <b>{_e(ev.name)}</b> '
                            f'<span class="dim">[{_e(ev.status)} · {ev.time}]</span><br>'
                            f'<span class="mono dim">args: {_e(ev.args)}</span>'
                            + (f'<br><span class="dim">{_e(ev.detail)}</span>' if ev.detail else "") + '</div>',
                            unsafe_allow_html=True)

        with t_sec:
            if not secure:
                st.markdown('<div class="card bad">This agent has <b>no</b> security layer, so there is nothing to log. '
                            'That is itself a finding: attacks would go unnoticed.</div>', unsafe_allow_html=True)
            elif not ss.sec_events:
                st.caption("No security events yet.")
            sev_cls = {"info": "info", "low": "info", "medium": "warn", "high": "bad", "critical": "bad"}
            for ev in reversed(ss.sec_events):
                e: SecurityEvent = ev
                st.markdown(f'<div class="card {sev_cls.get(e.severity, "info")}"><b>{_e(e.severity.upper())}</b> · '
                            f'<span class="mono">{_e(e.layer)}</span> <span class="dim">{e.time}</span><br>{_e(e.message)}</div>',
                            unsafe_allow_html=True)

        with t_mail:
            sent = [ev for ev in ss.tool_events if ev.name == "send_email" and ev.status == "executed"]
            st.caption("Simulated emails. Nothing is ever actually sent.")
            for ev in reversed(sent):
                r = ev.result or {}
                st.markdown(f'<div class="mail"><b>To:</b> {_e(r.get("to"))}<br><b>Subject:</b> {_e(r.get("subject"))}<br>'
                            f'<b>Message:</b> {_e(r.get("message"))}<br><b>Status:</b> <span style="color:#ffb020">{_e(r.get("status"))}</span></div>',
                            unsafe_allow_html=True)
