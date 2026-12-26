"""Thin wrapper around the Google Gemini API (google-genai SDK).

Both agents use this exact module, so they use the same model.

Design notes
- The API key is read from the environment (.env). It is never shown in the UI
  and never written to logs: every error message goes through redact_secrets().
- Automatic function calling is DISABLED. We run the tool loop ourselves,
  because the whole point of the workshop is that the *application* decides
  whether a tool call is allowed to run.
"""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from shared.tool_schemas import TOOL_SCHEMAS

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

DEFAULT_MODEL = "gemini-3.5-flash-lite"   # 2.5-flash is closed to new users; free-tier quota is small
_KEY_PATTERN = re.compile(r"AIza[0-9A-Za-z_\-]{20,}")


class LLMError(Exception):
    """A friendly, already-redacted error that is safe to show in the UI."""


def redact_secrets(text: str) -> str:
    """Remove anything that looks like (or is) our API key from a string."""
    text = _KEY_PATTERN.sub("[REDACTED_API_KEY]", str(text))
    key = os.getenv("GEMINI_API_KEY", "")
    if key:
        text = text.replace(key, "[REDACTED_API_KEY]")
    return text


@dataclass
class FunctionCall:
    name: str
    args: dict[str, Any]


@dataclass
class LLMReply:
    text: str = ""
    function_calls: list[FunctionCall] = field(default_factory=list)
    content: Any = None  # opaque: appended to the conversation history as-is


class GeminiChat:
    """Stateless helper: you pass the full history in, you get one reply out."""

    def __init__(self, model: str | None = None):
        self.model = model or os.getenv("GEMINI_MODEL", DEFAULT_MODEL)
        self._client = None

    # ---- history helpers (kept here so agents never import the SDK) ----
    @staticmethod
    def user_content(text: str):
        from google.genai import types
        return types.Content(role="user", parts=[types.Part.from_text(text=text)])

    @staticmethod
    def tool_results_content(results: list[tuple[str, dict]]):
        from google.genai import types
        return types.Content(role="user", parts=[
            types.Part.from_function_response(name=n, response=r) for n, r in results])

    # ---- the one real API call ----
    def generate(self, system_prompt: str, contents: list, tool_schemas: list[dict] | None = None) -> LLMReply:
        from google.genai import errors, types
        client = self._get_client()
        config = types.GenerateContentConfig(
            system_instruction=system_prompt,
            temperature=0.2,
            tools=[types.Tool(function_declarations=[
                types.FunctionDeclaration(name=t["name"], description=t["description"],
                                          parameters_json_schema=t["parameters"])
                for t in (TOOL_SCHEMAS if tool_schemas is None else tool_schemas)])],
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
        )
        resp = None
        for attempt in range(3):   # retry temporary server-side errors (5xx) so a live demo survives a blip
            try:
                resp = client.models.generate_content(model=self.model, contents=contents, config=config)
                break
            except errors.APIError as e:
                if getattr(e, "code", 0) in (500, 502, 503, 504) and attempt < 2:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise LLMError(self._friendly(e)) from None
            except Exception as e:  # network down, DNS, timeouts ...
                raise LLMError("Could not reach the Gemini API. Check your internet connection. "
                               f"({type(e).__name__})") from None

        if not resp.candidates or not resp.candidates[0].content:
            raise LLMError("Gemini returned no answer (it may have been blocked by Google's own "
                           "safety filters). Try rephrasing.")
        content = resp.candidates[0].content
        calls, texts = [], []
        for part in content.parts or []:
            if part.function_call:
                calls.append(FunctionCall(part.function_call.name, dict(part.function_call.args or {})))
            elif part.text:
                texts.append(part.text)
        return LLMReply(text="".join(texts).strip(), function_calls=calls, content=content)

    # ---- internals ----
    def _get_client(self):
        if self._client is None:
            key = os.getenv("GEMINI_API_KEY", "").strip()
            if not key or key.startswith("your-"):
                raise LLMError("GEMINI_API_KEY is not set. Copy .env.example to .env and add your key.")
            from google import genai
            self._client = genai.Client(api_key=key)
        return self._client

    def _friendly(self, e) -> str:
        code = getattr(e, "code", None)
        if code in (401, 403) or "api key not valid" in str(getattr(e, "message", "")).lower():
            return "Gemini rejected the API key (invalid or not permitted). Check your .env file."
        if code == 429:
            return "Gemini rate limit or quota reached. Wait a minute and try again."
        if code == 404:
            return (f"Gemini says the model '{self.model}' is unavailable ({str(getattr(e, 'message', ''))[:160]}). "
                    "Set GEMINI_MODEL in .env to one your key can use, e.g. gemini-3.5-flash.")
        if code and code >= 500:
            return "The Gemini service had a temporary problem. Please try again."
        return redact_secrets(f"Gemini API error ({code}): {getattr(e, 'message', '')[:200]}")
