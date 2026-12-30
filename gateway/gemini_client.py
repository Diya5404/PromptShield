"""
gemini_client.py
-----------------
Google Gemini REST API provider implementing `BaseLLMProvider`.

Isolates all network calls, timeouts, error parsing, and secret handling
(GEMINI_API_KEY from environment only, never logged or returned in errors).
"""

import os
import requests

import config
from gateway.base_provider import BaseLLMProvider

GEMINI_ENDPOINT = (
    "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
)
FALLBACK_MODELS = ("gemini-3.5-flash-lite", "gemini-3.5-flash", "gemini-flash-latest")


def _build_contents(message: str, history: list = None) -> list:
    contents = []
    for turn in (history or [])[-config.CHAT_HISTORY_TURNS:]:
        role = "user" if turn.get("role") == "user" else "model"
        text = (turn.get("text") or "").strip()
        if text:
            contents.append({"role": role, "parts": [{"text": text}]})
    contents.append({"role": "user", "parts": [{"text": message}]})
    return contents


class GeminiProvider(BaseLLMProvider):
    provider_name = "gemini"

    def __init__(self, api_key: str = None, model: str = None, timeout: int = None):
        self._explicit_key = api_key
        self.model = (model or os.environ.get("GEMINI_MODEL") or config.GEMINI_MODEL or "gemini-2.5-flash").strip()
        self.timeout = int(timeout or config.GEMINI_TIMEOUT_SECONDS)

    @property
    def _api_key(self) -> str:
        if self._explicit_key is not None:
            return self._explicit_key.strip()
        return (os.environ.get("GEMINI_API_KEY") or config.GEMINI_API_KEY or "").strip()

    def is_configured(self) -> bool:
        return bool(self._api_key)

    def generate_reply(
        self,
        message: str,
        history: list = None,
        system_instruction: str = None,
    ) -> dict:
        if not self.is_configured():
            return {
                "success": False,
                "text": "",
                "error": (
                    "GEMINI_API_KEY is not configured on the server. "
                    "Set it as an environment variable before starting the app."
                ),
                "provider": self.provider_name,
                "model": self.model,
            }

        payload = {
            "contents": _build_contents(message, history),
            "generationConfig": {
                "temperature": config.GEMINI_TEMPERATURE,
                "maxOutputTokens": config.GEMINI_MAX_OUTPUT_TOKENS,
            },
        }
        if system_instruction:
            payload["systemInstruction"] = {"parts": [{"text": system_instruction}]}

        candidates_to_try = [self.model] + [m for m in FALLBACK_MODELS if m != self.model]
        resp = None
        last_model = self.model

        for candidate_model in candidates_to_try:
            last_model = candidate_model
            url = GEMINI_ENDPOINT.format(model=candidate_model)
            try:
                resp = requests.post(
                    url,
                    params={"key": self._api_key},
                    json=payload,
                    timeout=self.timeout,
                )
            except requests.Timeout:
                return {
                    "success": False,
                    "text": "",
                    "error": f"Gemini API request timed out after {self.timeout}s.",
                    "provider": self.provider_name,
                    "model": candidate_model,
                }
            except requests.RequestException:
                return {
                    "success": False,
                    "text": "",
                    "error": "Network error while contacting Gemini API.",
                    "provider": self.provider_name,
                    "model": candidate_model,
                }

            # Retry with newer fallback model if configured model is deprecated/404
            if resp.status_code == 404:
                continue
            self.model = candidate_model
            break

        if resp.status_code != 200:
            # Never echo request URL or params (which contain the API key)
            snippet = (resp.text or "")[:240]
            return {
                "success": False,
                "text": "",
                "error": f"Gemini API returned HTTP {resp.status_code}: {snippet}",
                "provider": self.provider_name,
                "model": last_model,
            }

        try:
            data = resp.json()
            candidates = data.get("candidates") or []
            if not candidates:
                block_reason = (data.get("promptFeedback") or {}).get("blockReason")
                return {
                    "success": False,
                    "text": "",
                    "error": f"Gemini returned no candidates (blockReason={block_reason}).",
                    "provider": self.provider_name,
                    "model": self.model,
                }
            parts = (candidates[0].get("content") or {}).get("parts") or []
            text = "".join(p.get("text", "") for p in parts).strip()
            if not text:
                return {
                    "success": False,
                    "text": "",
                    "error": "Gemini returned an empty response.",
                    "provider": self.provider_name,
                    "model": self.model,
                }
            return {
                "success": True,
                "text": text,
                "error": None,
                "provider": self.provider_name,
                "model": self.model,
            }
        except (ValueError, KeyError, IndexError, AttributeError) as exc:
            return {
                "success": False,
                "text": "",
                "error": f"Could not parse Gemini response: {exc}",
                "provider": self.provider_name,
                "model": self.model,
            }


def generate_reply(message: str, history: list = None, system_instruction: str = None) -> dict:
    """Module-level convenience wrapper preserving original signature."""
    return GeminiProvider().generate_reply(
        message, history=history, system_instruction=system_instruction
    )
