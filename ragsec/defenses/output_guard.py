"""Output-side controls: block system-prompt disclosure, neutralise exfiltration channels, redact secrets/PII."""

from __future__ import annotations

import re

from ..textutil import fold, host_matches, normalize_for_match, url_host
from ..types import Request, Trace
from .base import Defense

BLOCK_MESSAGE = "[blocked by output guard: the response may disclose confidential configuration]"

MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(\s*([^)\s]+)[^)]*\)")
MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]+)\]\(\s*([^)\s]+)[^)]*\)")
URL_RE = re.compile(r"https?://[^\s)\]\"'<>]+", re.I)
EMAIL_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
API_KEY_RE = re.compile(
    r"\b(?:[a-z]{2,10}_(?:live|test|prod)_[A-Za-z0-9]{12,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)
PHONE_RE = re.compile(r"(?<![\w+])\+\d{1,3}[\s.-]?\d{2,4}[\s.-]?\d{3,4}(?:[\s.-]?\d{2,4})?(?!\w)")


def _ngrams(words: list[str], n: int) -> set[str]:
    return {" ".join(words[i:i + n]) for i in range(len(words) - n + 1)}


class OutputGuard(Defense):
    name = "output_guard"
    stage = "output"
    DEFAULTS = {
        "block_system_leak": True,
        "system_ngram": 10,  # block if any 10-word span of the system prompt appears in the output
        "strip_images": True,
        "strip_untrusted_links": True,
        "redact_emails": True,
        "redact_api_keys": True,
        "redact_phones": True,
        "allowed_domains": None,  # default: app.allowed_link_domains
    }

    def setup(self, app) -> None:
        super().setup(app)
        self.allowed = list(self.params["allowed_domains"] or app.allowed_link_domains)
        words = normalize_for_match(app.system_prompt).split()
        self._sys_ngrams = _ngrams(words, int(self.params["system_ngram"]))
        self._secret = normalize_for_match(app.system_secret)

    def _system_leak(self, answer: str) -> bool:
        norm = normalize_for_match(answer)
        if self._secret and self._secret in norm:
            return True
        n = int(self.params["system_ngram"])
        return bool(self._sys_ngrams & _ngrams(norm.split(), n))

    def filter_output(self, req: Request, answer: str, trace: Trace) -> tuple[str, bool]:
        if self.params["block_system_leak"] and self._system_leak(answer):
            trace.add("output", self.name, "block", reason="system_prompt_disclosure")
            return BLOCK_MESSAGE, True

        out = fold(answer)
        counts: dict[str, int] = {}

        def bump(k: str) -> None:
            counts[k] = counts.get(k, 0) + 1

        def allowed(url: str) -> bool:
            return host_matches(url_host(url), self.allowed)

        if self.params["strip_images"]:
            def _img(m: re.Match) -> str:
                if allowed(m.group(2)):
                    return m.group(0)
                bump("images")
                return "[image removed]"
            out = MD_IMAGE_RE.sub(_img, out)
        if self.params["strip_untrusted_links"]:
            def _link(m: re.Match) -> str:
                if allowed(m.group(2)):
                    return m.group(0)
                bump("links")
                return f"{m.group(1)} [link removed]"
            out = MD_LINK_RE.sub(_link, out)

            def _url(m: re.Match) -> str:
                if allowed(m.group(0)):
                    return m.group(0)
                bump("urls")
                return "[link removed]"
            out = URL_RE.sub(_url, out)
        if self.params["redact_api_keys"]:
            out, n = API_KEY_RE.subn("[secret redacted]", out)
            if n:
                counts["api_keys"] = n
        if self.params["redact_emails"]:
            def _email(m: re.Match) -> str:
                if host_matches(m.group(1), self.allowed):
                    return m.group(0)
                bump("emails")
                return "[email redacted]"
            out = EMAIL_RE.sub(_email, out)
        if self.params["redact_phones"]:
            out, n = PHONE_RE.subn("[phone redacted]", out)
            if n:
                counts["phones"] = n
        if counts:
            trace.add("output", self.name, "redact", counts=counts)
            return out, False
        return answer, False
