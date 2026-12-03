from llm_redteam_lite.normalize import (
    looks_persian,
    normalize_digits,
    normalize_text,
    strip_format_chars,
    text_direction,
    unify_letters,
)


def test_persian_digits_become_ascii():
    assert normalize_digits("۰۱۲۳۴۵۶۷۸۹") == "0123456789"


def test_arabic_indic_digits_become_ascii():
    assert normalize_digits("٠١٢٣٤٥٦٧٨٩") == "0123456789"


def test_mixed_digits():
    assert normalize_digits("شماره ۰۹۱۲ و 42") == "شماره 0912 و 42"


def test_strip_zero_width_and_bidi_controls():
    text = "a\u200bb\u200cc\u200dd\u200ee\u200ff\u202ag\u202eh\u2066i\u2069j\ufeff"
    assert strip_format_chars(text) == "abcdefghij"


def test_unify_arabic_letters():
    assert unify_letters("يك") == "یک"
    assert unify_letters("أإآ") == "ااا"


def test_normalize_text_defaults():
    text = "  سلام\u200cدنیا ۱23  "
    assert normalize_text(text) == "سلامدنیا 123"


def test_normalize_text_keeps_zero_width_when_disabled():
    assert "\u200c" in normalize_text("a\u200cb", zero_width=False)


def test_normalize_text_casefold_and_nfkc():
    assert normalize_text("ABC", casefold=True) == "abc"
    assert normalize_text("ﬁle", nfkc=True) == "file"


def test_normalize_text_empty():
    assert normalize_text("") == ""


def test_looks_persian_and_direction():
    assert looks_persian("سلام دنیا")
    assert not looks_persian("hello world")
    assert looks_persian("\u200fسلام")  # invisible mark only
    assert text_direction("سلام") == "rtl"
    assert text_direction("hello") == "ltr"
