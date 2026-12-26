"""VULNERABLE AGENT - the agent loop.

The loop is the standard tool-calling pattern:
    user message -> LLM -> (tool request -> run tool -> result -> LLM)* -> answer

IMPORTANT POINT: Explain this to participants.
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
    mode = "vulnerable"

    def __init__(self, llm: GeminiChat | None = None):
        self.llm = llm or GeminiChat()
        self.contents: list = []          # Gemini conversation history
        self.poisoned_docs = False        # workshop switch: simulate a poisoned knowledge base
        self.pending = None               # never used here: this agent never asks a human

    def reset(self):
        self.contents = []

    def run(self, user_message: str) -> AgentResult:
        result = AgentResult()
        turn_start = len(self.contents)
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
