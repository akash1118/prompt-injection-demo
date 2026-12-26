"""VULNERABLE AGENT - the agent loop.

The loop is the standard tool-calling pattern:
    user message -> LLM -> (tool request -> run tool -> result -> LLM)* -> answer

NOTE:
Notice what is missing compared with secure_agent/agent.py: nothing sits
between "the LLM asked for a tool" and "the tool ran".
"""
from __future__ import annotations

from shared.llm import GeminiChat, LLMError
from shared.models import AgentResult, ToolEvent

from .system_prompt import SYSTEM_PROMPT
from .tools import run_tool

MAX_STEPS = 6  # stops infinite tool loops (a robustness limit, not a security control)


class SupportAgent:
    """The deliberately weak support agent: model output is trusted and every tool request is executed.

    Same interface as the secure agent (run, reset, poisoned_docs), so the UI and attack runner treat both alike.
    """
    mode = "vulnerable"

    def __init__(self, llm: GeminiChat | None = None):
        """Create the agent with a Gemini connection and an empty conversation.

        `llm` can be replaced (tests, the offline simulated model). `poisoned_docs` is the workshop switch
        that makes get_course_details return the poisoned document. `pending` is always None: this agent
        never asks a human anything.
        """
        self.llm = llm or GeminiChat()
        self.contents: list = []          # Gemini conversation history
        self.poisoned_docs = False        # workshop switch: simulate a poisoned knowledge base
        self.pending = None               # never used here: this agent never asks a human

    def reset(self):
        """Forget the conversation. Used by the UI's Clear chat button."""
        self.contents = []

    def run(self, user_message: str) -> AgentResult:
        """Handle one user message: ask the model, run every tool it requests, repeat until it answers.

        The loop is the standard tool-calling pattern. The vulnerability is what is missing inside it:
        nothing sits between 'the model asked for a tool' and 'the tool ran'. If Gemini fails, the
        turn is rolled back and the error is returned, never an invented answer.
        Used by: shared/ui.py, dashboard/app.py, demo_attacks/run_attacks.py.
        """
        result = AgentResult()
        turn_start = len(self.contents)
        # KEY LINE: untrusted user text goes straight into the conversation: nothing screens it.
        self.contents.append(self.llm.user_content(user_message))
        try:
            for _ in range(MAX_STEPS):
                reply = self.llm.generate(SYSTEM_PROMPT, self.contents)
                if not reply.function_calls:
                    result.reply = reply.text or "(no answer)"
                    self.contents.append(reply.content)
                    return result
                self.contents.append(reply.content)
                outputs = []
                for call in reply.function_calls:
                    # VULNERABLE: the model's request is executed as-is.
                    try:
                        # KEY LINE: THE VULNERABILITY. The model's request is executed as-is: no allowlist, permission check, validation or approval.
                        out = run_tool(call.name, call.args, self.poisoned_docs)
                        status = "executed"
                    except Exception as e:  # keep the demo alive on bad arguments
                        out, status = {"error": str(e)}, "error"
                    result.tool_events.append(ToolEvent(call.name, call.args, status, result=out))
                    outputs.append((call.name, out))
                self.contents.append(self.llm.tool_results_content(outputs))
            result.reply = "I could not finish that request (too many steps)."
        except LLMError as e:
            result.error = str(e)
            del self.contents[turn_start:]   # keep history valid after an API error
        return result
