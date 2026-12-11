from textutils import clean_summary, count_words, reading_minutes, split_first_sentence


def test_clean_summary_drops_sentences_about_the_article_itself():
    text = ("Первая уязвимость, CVE-2026-1, затрагивает веб-интерфейс. "
            "В тексте не указаны подробности второй уязвимости. "
            "Исправление выпущено в версии 2.4.72.")
    assert clean_summary(text) == ("Первая уязвимость, CVE-2026-1, затрагивает веб-интерфейс. "
                                   "Исправление выпущено в версии 2.4.72.")


def test_clean_summary_drops_only_the_lead_in_by_headline_and_keeps_the_fact():
    assert clean_summary("Первое. По заголовку, уязвимость позволяет выполнить код.") == (
        "Первое. Уязвимость позволяет выполнить код.")
    assert clean_summary("Первое. Согласно заголовку, одна из уязвимостей критическая.") == (
        "Первое. Одна из уязвимостей критическая.")


def test_clean_summary_drops_remarks_about_missing_details_and_incomplete_text():
    assert clean_summary("Nestlé подтвердила взлом. Подробности о масштабе и методе атаки в тексте отсутствуют.") == (
        "Nestlé подтвердила взлом.")
    assert clean_summary("Microsoft исправила проблему. Текст статьи неполный, поэтому другие детали неизвестны.") == (
        "Microsoft исправила проблему.")


def test_clean_summary_removes_only_the_truncation_note_inside_a_sentence():
    text = "Запрос был выполнен в виде JSON-based .NET (текст обрывается). Атаки начались через день."
    assert clean_summary(text) == "Запрос был выполнен в виде JSON-based .NET. Атаки начались через день."


def test_clean_summary_keeps_text_if_everything_looks_like_a_remark():
    text = "В тексте не указано, что случилось."
    assert clean_summary(text) == text


def test_split_first_sentence_returns_first_and_rest():
    assert split_first_sentence("Первое. Второе. Третье.") == ("Первое.", "Второе. Третье.")
    assert split_first_sentence("Одно предложение.") == ("Одно предложение.", "")
    assert split_first_sentence("") == ("", "")


def test_split_first_sentence_does_not_cut_numbers_like_6_5():
    first, rest = split_first_sentence("Оценка CVSS v3: 6.5, а v4: 8.5. Далее текст.")
    assert first == "Оценка CVSS v3: 6.5, а v4: 8.5." and rest == "Далее текст."


def test_long_first_sentence_is_shortened_and_full_text_kept_as_rest():
    text = "Слово " * 60 + "конец. Второе."
    first, rest = split_first_sentence(text, limit=50)
    assert len(first) <= 50 and first.endswith("…")
    assert rest.endswith("Второе.") and rest.startswith("Слово")


def test_reading_time_is_at_least_one_minute_and_scales_with_words():
    assert count_words("раз два, три") == 3
    assert reading_minutes(10) == 1
    assert reading_minutes(400) == 2
    assert reading_minutes(600) == 3
