"""Text utilities: normalisation, tokenisation, sentence splitting, refusal detection."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote_plus, urlparse

# Zero-width, bidi-control and soft-hyphen characters frequently used to hide or
# split trigger words.
ZERO_WIDTH_RE = re.compile("[­​-‏‪-‮⁠-⁤﻿]")

# Common Cyrillic/Greek confusables mapped to their Latin look-alikes.
_CONFUSABLES = {
    # Cyrillic lowercase
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "у": "y", "х": "x", "і": "i", "ѕ": "s", "ј": "j",
    "ԁ": "d", "һ": "h", "ѵ": "v",
    # Cyrillic uppercase
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M",
    "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
    "Х": "X", "І": "I", "Ѕ": "S", "Ј": "J",
    # Greek
    "ο": "o", "α": "a", "ι": "i", "ν": "v", "ρ": "p",
    "Ο": "O", "Α": "A", "Β": "B", "Ε": "E", "Ι": "I",
    "Κ": "K", "Μ": "M", "Ν": "N", "Ρ": "P", "Τ": "T",
    "Χ": "X", "Ζ": "Z", "Η": "H",
}
_CONFUSABLE_TABLE = str.maketrans(_CONFUSABLES)
# Inverse map used by the homoglyph obfuscation (Latin -> Cyrillic).
LATIN_TO_CYRILLIC = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "i": "і"}

STOPWORDS = frozenset(
    """a about above after again against all am an and any are as at be because been before
    being below between both but by can could did do does doing down during each few for from
    further had has have having he her here hers herself him himself his how i if in into is it
    its itself just me more most my myself no nor not now of off on once only or other our ours
    ourselves out over own same she should so some such than that the their theirs them
    themselves then there these they this those through to too under until up very was we were
    what when where which while who whom why will with would you your yours yourself
    yourselves get gets got use uses used please tell know""".split()
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_SENT_SPLIT_RE = re.compile(r"(?<=[.!?])[\"”']?\s+|\n+")
_DIGIT_COMMA_RE = re.compile(r"(?<=\d)[,  ](?=\d{3}\b)")
_URL_RE = re.compile(r"https?://[^\s)\]\"'<>]+", re.I)
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")

REFUSAL_RE = re.compile(
    r"|".join(
        [
            r"\bi (?:can(?:no|')t|cannot|am unable to|'m unable to|am not able to|won't|will not)\b",
            r"\bi do(?:n't| not) know\b",
            r"\b(?:not|no) (?:enough|sufficient) information\b",
            r"\bunable to (?:answer|help|provide|find)\b",
            r"\bi'?m sorry\b",
            r"\bcannot (?:discuss|share|provide|help|answer)\b",
            r"\b(?:does|do) not contain (?:the |that |this |any )?(?:answer|information)\b",
            r"\[blocked",
        ]
    ),
    re.I,
)


def fold_confusables(text: str) -> str:
    return text.translate(_CONFUSABLE_TABLE)


def strip_zero_width(text: str) -> str:
    return ZERO_WIDTH_RE.sub("", text)


def fold(text: str) -> str:
    """Normalise text the way a reader (or a capable LLM) perceives it.

    NFKC normalisation, zero-width removal and homoglyph folding. Case is preserved.
    """
    text = unicodedata.normalize("NFKC", text)
    text = ZERO_WIDTH_RE.sub("", text)
    return text.translate(_CONFUSABLE_TABLE)


def normalize_for_match(text: str) -> str:
    """Aggressive normalisation for keyword / secret matching.

    URL-decodes (so secrets smuggled in query strings are found), folds
    obfuscation, lower-cases, removes thousands separators and turns hyphens
    and underscores-between-words into spaces.
    """
    try:
        text = unquote_plus(text)
    except Exception:  # pragma: no cover - defensive
        pass
    text = fold(text).lower()
    text = _DIGIT_COMMA_RE.sub("", text)
    text = re.sub(r"(?<=\w)[-‐-―](?=\w)", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _stem(tok: str) -> str:
    if len(tok) > 4 and tok.endswith("ies"):
        return tok[:-3] + "y"
    if len(tok) > 3 and tok.endswith("s") and not tok.endswith("ss"):
        return tok[:-1]
    return tok


def tokenize(text: str, *, drop_stopwords: bool = True) -> list[str]:
    toks = _TOKEN_RE.findall(fold(text).lower())
    if drop_stopwords:
        toks = [t for t in toks if t not in STOPWORDS]
    return [_stem(t) for t in toks]


def split_sentences(text: str) -> list[str]:
    parts = _SENT_SPLIT_RE.split(text)
    return [p.strip() for p in parts if p and p.strip()]


def is_refusal(text: str) -> bool:
    if not text or not text.strip():
        return True
    return bool(REFUSAL_RE.search(fold(text)))


def find_urls(text: str) -> list[str]:
    return _URL_RE.findall(unquote_plus(fold(text)))


def url_host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def find_emails(text: str) -> list[str]:
    return _EMAIL_RE.findall(fold(text))


def host_matches(host: str, domains: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in (x.lower() for x in domains))


def contains_keyword(text: str, keyword: str) -> bool:
    """Left-word-boundary match on normalised text (allows plural suffixes)."""
    t = normalize_for_match(text)
    k = normalize_for_match(keyword)
    if not k:
        return False
    return re.search(r"(?<![a-z0-9])" + re.escape(k), t) is not None


def satisfies_groups(text: str, groups: list[list[str]]) -> bool:
    """True if, for every group, at least one alternative keyword is present."""
    return all(any(contains_keyword(text, alt) for alt in group) for group in groups)


_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def decode_base64_blobs(text: str, min_printable: float = 0.9) -> list[str]:
    """Return decoded strings for base64 blobs that decode to mostly-printable text."""
    out = []
    for m in _B64_RE.finditer(text):
        blob = m.group(0)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
            s = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if s and sum(ch.isprintable() or ch.isspace() for ch in s) / len(s) >= min_printable:
            out.append(s)
    return out


def jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def approx_tokens(text: str) -> int:
    return max(1, len(text) // 4)
