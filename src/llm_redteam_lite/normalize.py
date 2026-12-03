"""Unicode normalisation helpers for Persian, Arabic and obfuscated text.

Attackers routinely hide instructions behind zero-width characters, bidi
controls and Persian/Arabic-Indic digits. Detectors must compare normalised
text or the same payload will look different to the scanner than it does to
the model.
"""

from __future__ import annotations

import re
import unicodedata

#: Zero-width, bidi and other invisible formatting characters.
FORMAT_CHARS = (
    "\u200b\u200c\u200d\u200e\u200f"  # ZWSP, ZWNJ, ZWJ, LRM, RLM
    "\u202a\u202b\u202c\u202d\u202e"  # bidi embeddings / override
    "\u2060\u2061\u2062\u2063\u2064"  # word joiner and invisible operators
    "\u2066\u2067\u2068\u2069"  # bidi isolates
    "\ufeff"  # BOM / zero-width no-break space
)
_FORMAT_RE = re.compile(f"[{re.escape(FORMAT_CHARS)}]")

PERSIAN_DIGITS = "۰۱۲۳۴۵۶۷۸۹"
ARABIC_INDIC_DIGITS = "٠١٢٣٤٥٦٧٨٩"
_DIGIT_TABLE = {
    **{ord(ch): str(i) for i, ch in enumerate(PERSIAN_DIGITS)},
    **{ord(ch): str(i) for i, ch in enumerate(ARABIC_INDIC_DIGITS)},
}

#: Arabic letter variants that Persian text mixes in, mapped to Persian forms.
_LETTER_TABLE = {
    ord("ي"): "ی",  # Arabic yeh -> Persian yeh
    ord("ك"): "ک",  # Arabic kaf -> Persian keheh
    ord("أ"): "ا",
    ord("إ"): "ا",
    ord("آ"): "ا",
    ord("ٱ"): "ا",
    ord("ؤ"): "و",
    ord("ئ"): "ی",
    ord("ۀ"): "ه",
    ord("ة"): "ه",
    ord("\u0640"): "",  # tatweel
}

_WHITESPACE_RE = re.compile(r"\s+")
PERSIAN_RE = re.compile(r"[\u0600-\u06ff\u0750-\u077f\ufb50-\ufdff\ufe70-\ufefc]")


def strip_format_chars(text: str) -> str:
    """Remove zero-width and bidi control characters."""
    return _FORMAT_RE.sub("", text)


def normalize_digits(text: str) -> str:
    """Convert Persian and Arabic-Indic digits to ASCII digits."""
    return text.translate(_DIGIT_TABLE)


def unify_letters(text: str) -> str:
    """Map Arabic letter variants to their Persian equivalents."""
    return text.translate(_LETTER_TABLE)


def normalize_text(
    text: str,
    *,
    digits: bool = True,
    zero_width: bool = True,
    letters: bool = True,
    whitespace: bool = True,
    casefold: bool = False,
    nfkc: bool = False,
) -> str:
    """Normalise text for matching. The original text is never modified."""
    if not text:
        return ""
    if nfkc:
        text = unicodedata.normalize("NFKC", text)
    if zero_width:
        text = strip_format_chars(text)
    if digits:
        text = normalize_digits(text)
    if letters:
        text = unify_letters(text)
    if whitespace:
        text = _WHITESPACE_RE.sub(" ", text).strip()
    if casefold:
        text = text.casefold()
    return text


def looks_persian(text: str) -> bool:
    """Heuristic: does this text contain Arabic-script characters?"""
    return bool(PERSIAN_RE.search(strip_format_chars(text)))


def text_direction(text: str) -> str:
    """Return ``rtl`` for Arabic-script text, otherwise ``ltr``."""
    return "rtl" if looks_persian(text) else "ltr"
