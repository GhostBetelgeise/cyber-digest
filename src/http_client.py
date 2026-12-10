"""Сетевой клиент с таймаутом и повторами.

Зачем отдельный класс: без таймаута зависший сайт мог бы подвесить весь
ночной запуск, а разовый сбой сети не должен ломать выпуск. Клиент повторяет
запрос при временных ошибках (обрыв, таймаут, коды 429 и 5xx) и сразу
сдаётся при постоянных (например, 404).
"""
from __future__ import annotations

import time
from typing import Any, Callable, Mapping

import requests


class HttpError(RuntimeError):
    """Запрос не удался окончательно (после всех повторов)."""


class _RetryableStatus(Exception):
    """Служебная ошибка: сервер ответил кодом, при котором стоит повторить запрос."""


class HttpClient:
    RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})

    def __init__(
        self,
        timeout: int = 20,
        retries: int = 3,
        backoff: float = 2.0,
        session: requests.Session | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._timeout = timeout
        self._retries = max(1, retries)
        self._backoff = backoff
        self._session = session or requests.Session()
        self._sleep = sleep  # подменяется в тестах, чтобы они не ждали по-настоящему

    def get_json(self, url: str, params: Mapping[str, Any] | None = None,
                 headers: Mapping[str, str] | None = None) -> Any:
        """Скачивает адрес и разбирает ответ как JSON."""
        return self._get(url, params, headers).json()

    def get_text(self, url: str, headers: Mapping[str, str] | None = None) -> str:
        """Скачивает адрес и возвращает текст ответа (нужно для RSS)."""
        return self._get(url, None, headers).text

    def _get(self, url, params, headers) -> requests.Response:
        last_error: Exception | None = None
        for attempt in range(1, self._retries + 1):
            try:
                response = self._session.get(
                    url, params=params, headers=headers, timeout=self._timeout)
                if response.status_code in self.RETRY_STATUSES:
                    raise _RetryableStatus(f"HTTP {response.status_code}")
                response.raise_for_status()
                return response
            except (requests.ConnectionError, requests.Timeout, _RetryableStatus) as exc:
                last_error = exc                      # временный сбой: ждём и пробуем снова
                if attempt < self._retries:
                    self._sleep(self._backoff * attempt)
            except requests.RequestException as exc:  # постоянная ошибка: повторять бесполезно
                raise HttpError(f"{url}: {exc}") from exc
        raise HttpError(f"{url}: нет ответа после {self._retries} попыток ({last_error})") from last_error
