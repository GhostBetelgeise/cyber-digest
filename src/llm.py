"""Доступ к нейросети.

Остальной код знает только про интерфейс ChatClient («задай вопрос, получи
текст»). Так провайдера можно заменить, а в тестах подставить заглушку и не
тратить токены.
"""
from __future__ import annotations

import logging
import os
from typing import Protocol

log = logging.getLogger(__name__)


class ChatClient(Protocol):
    """Минимальный интерфейс: система + вопрос -> текст ответа."""

    def complete(self, system: str, user: str, max_tokens: int) -> str: ...


class OpenAiChatClient:
    """Реализация поверх любого OpenAI-совместимого API (адрес и модель из переменных окружения)."""

    def __init__(self, api_key: str, base_url: str, model: str) -> None:
        from openai import OpenAI  # импорт здесь: тестам библиотека не нужна
        self._client = OpenAI(api_key=api_key, base_url=base_url)
        self._model = model
        self.tokens_in = 0
        self.tokens_out = 0

    @classmethod
    def from_env(cls) -> "OpenAiChatClient":
        """Создаёт клиент из LLM_API_KEY, LLM_BASE_URL, LLM_MODEL; понятно ругается, если чего-то нет."""
        names = ("LLM_API_KEY", "LLM_BASE_URL", "LLM_MODEL")
        missing = [n for n in names if not os.environ.get(n)]
        if missing:
            raise RuntimeError(f"Не заданы секреты: {', '.join(missing)}")
        return cls(*(os.environ[n] for n in names))

    def complete(self, system: str, user: str, max_tokens: int) -> str:
        response = self._client.chat.completions.create(
            model=self._model, max_tokens=max_tokens,
            messages=[{"role": "system", "content": system},
                      {"role": "user", "content": user}],
        )
        if response.usage:
            self.tokens_in += response.usage.prompt_tokens
            self.tokens_out += response.usage.completion_tokens
        choice = response.choices[0]
        text = choice.message.content or ""
        if not text:
            log.warning("Пустой ответ нейросети, finish_reason=%s", choice.finish_reason)
        return text
