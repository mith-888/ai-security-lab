import os
from google import genai


DEFAULT_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")


class LLMClient:
    """Shared LLM wrapper supporting live Gemini API and offline Mock mode."""

    def __init__(self, model: str = DEFAULT_MODEL, mock: bool | None = None):
        self.model = model
        self.mock = (
            mock
            if mock is not None
            else os.getenv("MOCK_LLM", "0") == "1"
        )
        self._client = None if self.mock else genai.Client()

    def generate(self, prompt: str, system_instruction: str = "") -> str:
        if self.mock:
            return f"[MOCK RESPONSE] Processed: {prompt[:80]}"

        config = {"system_instruction": system_instruction} if system_instruction else None
        response = self._client.models.generate_content(
            model=self.model,
            contents=prompt,
            config=config,
        )
        return response.text or ""
