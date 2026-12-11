"""Небольшие функции для текста: очистка резюме и подсчёт времени чтения.

Здесь нет ни сети, ни нейросети. Функции работают с готовым текстом, поэтому их
легко проверить тестами и использовать и на сайте, и в Telegram.
"""
from __future__ import annotations

import re

# Граница предложения: после точки, «!» или «?» стоит пробел.
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")

# Пометка вида «(текст обрывается)» внутри предложения: убираем только её, а не всё предложение.
_TRUNCATED = re.compile(r"\s*\((?:текст|фрагмент)[^)]*обрывается[^)]*\)", re.IGNORECASE)

# Предложения о самой статье («в тексте не указано», «текст неполный»): читателю они ничего не дают.
_META = re.compile("|".join([
    r"в тексте (?:статьи )?не (?:указан|приводятся|содержится)",
    r"не указан[оы]? в тексте",
    r"в тексте[^.]{0,60}отсутству",
    r"(?:текст|фрагмент) (?:статьи )?(?:обрывается|неполн|обрезан)",
    r"в заголовке (?:также )?указано",
    r"в сводке не приводятся",
]), re.IGNORECASE)

# Вводная «По заголовку, …» или «Согласно заголовку, …»: сам факт полезен, поэтому убираем только вводную.
_LEAD = re.compile(r"^(?:по|согласно) (?:его |её )?заголовку,?\s*", re.IGNORECASE)

# Средняя скорость чтения по-русски около 200 слов в минуту (в быту называют 120-180).
WORDS_PER_MINUTE = 200


def clean_summary(text: str) -> str:
    """Убирает из резюме оговорки о самой статье. Если убрать пришлось бы всё, возвращает текст как есть."""
    flat = " ".join((text or "").split())
    flat = _TRUNCATED.sub("", flat)
    kept = []
    for sentence in _SENTENCE_END.split(flat):
        if not sentence or _META.search(sentence):
            continue
        cleaned = _LEAD.sub("", sentence)
        if cleaned != sentence and cleaned:
            cleaned = cleaned[0].upper() + cleaned[1:]
        kept.append(cleaned)
    return " ".join(kept) if kept else flat


def split_first_sentence(text: str, limit: int = 220) -> tuple[str, str]:
    """Делит текст на первое предложение и остальное.

    Если первое предложение длиннее limit, оно обрезается с многоточием, а в «остальное»
    попадает весь текст целиком: читатель сможет развернуть его и увидеть всё.
    """
    flat = " ".join((text or "").split())
    if not flat:
        return "", ""
    parts = _SENTENCE_END.split(flat, maxsplit=1)
    first, rest = parts[0], (parts[1] if len(parts) > 1 else "")
    if len(first) > limit:
        return first[: limit - 1].rstrip() + "…", flat
    return first, rest


def count_words(text: str) -> int:
    return len(re.findall(r"\w+", text or ""))


def reading_minutes(words: int) -> int:
    """Время чтения в минутах, не меньше одной."""
    return max(1, round(words / WORDS_PER_MINUTE))
