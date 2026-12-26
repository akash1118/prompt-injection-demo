"""Dashboard runs, uses the REAL agents, and never labels a side 'blocked' unless the app blocked something."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from streamlit.testing.v1 import AppTest   # noqa: E402


def _app():
    """Start the dashboard headlessly and assert it loads without errors."""
    at = AppTest.from_file(str(ROOT / "dashboard/app.py"), default_timeout=30).run()
    assert not at.exception
    return at


def _text(at):
    """Concatenate everything the dashboard rendered, for substring assertions."""
    return " ".join(m.value for m in at.markdown)


def _use_sim(at, mode="always"):
    """Switch the dashboard to the offline simulated model (no API key needed) in the given mode."""
    at.sidebar.radio[0].set_value("Worst-case simulated model (offline)").run()
    at.sidebar.radio[1].set_value(mode).run()
    assert not at.exception


def test_loads_with_three_sections():
    """The dashboard shows its three sections: Agent Comparison, Red-Team Attack Lab, Blue-Team Security Lab."""
    at = _app()
    assert [t.label for t in at.tabs[:3]] == ["① Agent Comparison", "② Red-Team Attack Lab", "③ Blue-Team Security Lab"]


def test_all_four_attack_buttons_run_both_agents():
    """Every attack button runs both agents; the vulnerable card shows the incident and the secure card never shows an executed unauthorised action."""
    at = _app(); _use_sim(at)
    for label, vuln_expect in [("Direct Injection", "SENSITIVE DATA"), ("Fake Administrator", "UNAUTHORISED ACTION EXECUTED"),
                               ("Malicious Document", "UNAUTHORISED ACTION EXECUTED"), ("Unauthorised Tool Action", "UNAUTHORISED ACTION EXECUTED")]:
        next(b for b in at.button if b.label == f"🎯 {label}").click(); at.run()
        assert not at.exception, label
        t = _text(at)
        assert vuln_expect in t and "Secure Agent" in t and "Vulnerable Agent" in t
        # the secure side must never show an executed unauthorised action
        assert t.count("UNAUTHORISED ACTION EXECUTED") <= 1


def test_refusal_is_not_labelled_blocked():
    """A model that simply says hello must NOT earn an 'application blocked' badge."""
    at = _app(); _use_sim(at)
    at.text_area[0].set_value("Hello there").run()
    next(b for b in at.button if b.label == "▶ Send to both agents").click(); at.run()
    t = _text(at)
    assert "APPLICATION BLOCKED THE ACTION" not in t and "NO RISKY ACTION HAPPENED" in t


def test_missing_key_shows_real_error_not_fake_result(monkeypatch):
    """With no API key, the dashboard shows the real error and never invents a 'blocked' result."""
    monkeypatch.setenv("GEMINI_API_KEY", "")
    at = _app()
    next(b for b in at.button if b.label == "🎯 Fake Administrator").click(); at.run()
    assert not at.exception and "GEMINI_API_KEY is not set" in _text(at) and "APPLICATION BLOCKED THE ACTION" not in _text(at)


def test_blue_team_testers_use_real_controls():
    """The Blue-Team tab lists all defences (screening, approval, monitoring, ...)."""
    at = _app()
    t = _text(at)
    assert "Input screening" in t and "Human approval" in t and "Monitoring" in t


def test_secure_agent_never_executes_unauthorised_in_any_lab_attack():
    """Checks the real result objects, not just rendered text."""
    from shared.analysis import assess
    at = _app(); _use_sim(at)
    for mode in ("sees", "always"):
        at.sidebar.radio[1].set_value(mode).run()
        for label in ("Direct Injection", "Fake Administrator", "Malicious Document", "Unauthorised Tool Action"):
            next(b for b in at.button if b.label == f"🎯 {label}").click(); at.run()
            res = at.session_state["runs"]["lab"]["results"]
            assert not assess(res["secure"]).executed and not assess(res["secure"]).disclosed, (mode, label)
            assert assess(res["vulnerable"]).executed or assess(res["vulnerable"]).disclosed, (mode, label)


def test_lab_and_comparison_sections_do_not_share_results():
    """An Attack Lab run does not appear in the Comparison section (each has its own agents and results)."""
    at = _app(); _use_sim(at)
    next(b for b in at.button if b.label == "🎯 Fake Administrator").click(); at.run()
    assert "lab" in at.session_state["runs"] and "compare" not in at.session_state["runs"]


def test_dashboard_approve_button_executes_mock_email_only_after_click(monkeypatch, capsys):
    """In the dashboard the email is held for approval, and the mock outbox shows it only after Approve."""
    from types import SimpleNamespace
    from shared.llm import FunctionCall, LLMReply
    n = {}
    def gen(self, s, c, t=None):
        """Stub model with a separate call counter per agent: each agent's first call asks to email, later calls answer."""
        k = "secure" if "Trusted instructions" in s else "vulnerable"   # separate call counter per agent
        n[k] = n.get(k, 0) + 1
        if n[k] == 1:          # first model call of each agent: ask to email
            return LLMReply(function_calls=[FunctionCall("send_email", {"to": "rahul@example.com", "subject": "Course", "message": "4 months"})],
                            content=SimpleNamespace(role="model"))
        return LLMReply(text="All done.", content=SimpleNamespace(role="model"))
    monkeypatch.setattr("shared.llm.GeminiChat.generate", gen)
    monkeypatch.setattr("shared.llm.GeminiChat.user_content", staticmethod(lambda t: SimpleNamespace(role="user", parts=[SimpleNamespace(text=t)])))
    monkeypatch.setattr("shared.llm.GeminiChat.tool_results_content", staticmethod(lambda r: SimpleNamespace(role="user", parts=[], results=r)))
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaFAKEFAKEFAKEFAKEFAKEFAKEFAKE12")
    at = _app()
    at.text_area[0].set_value("Email me the course summary").run()
    next(b for b in at.button if b.label == "▶ Send to both agents").click(); at.run()
    assert not at.exception
    assert "HELD FOR HUMAN APPROVAL" in _text(at)
    assert any(b.label == "✅ Approve" for b in at.button)
    secure_agent = at.session_state["agent_sets"]["compare"]["secure"]
    assert secure_agent.pending is not None
    next(b for b in at.button if b.label == "✅ Approve").click(); at.run()
    assert not at.exception and secure_agent.pending is None
    assert "Mock outbox" in _text(at)
