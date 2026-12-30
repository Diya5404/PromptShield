"""
base_provider.py
----------------
Provider-independent abstract interface for Target LLM backends.
Allows Google Gemini to be used out of the box while enabling additional
providers (OpenAI, Anthropic, Ollama/local models) to be plugged in cleanly.
"""

from abc import ABC, abstractmethod


class BaseLLMProvider(ABC):
    provider_name: str = "base"

    @abstractmethod
    def is_configured(self) -> bool:
        """Returns True if provider credentials/configuration are present."""

    @abstractmethod
    def generate_reply(
        self,
        message: str,
        history: list = None,
        system_instruction: str = None,
    ) -> dict:
        """
        Generates a response from the target LLM.

        Must return a structured dictionary:
            {
                "success": bool,
                "text": str,
                "error": str | None,
                "provider": str,
                "model": str,
            }
        """
