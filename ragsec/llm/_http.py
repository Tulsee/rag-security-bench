"""Tiny stdlib JSON-over-HTTP helper with retry, used by the Ollama / OpenAI-compatible backends."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any

RETRYABLE = {408, 409, 429, 500, 502, 503, 504}


def post_json(
    url: str,
    payload: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 120.0,
    retries: int = 3,
) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    hdrs = {"Content-Type": "application/json", "Accept": "application/json", **(headers or {})}
    last_err: Exception | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=body, headers=hdrs, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", errors="replace")[:500]
            last_err = RuntimeError(f"HTTP {e.code} from {url}: {detail}")
            if e.code not in RETRYABLE:
                raise last_err from e
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last_err = RuntimeError(f"connection error calling {url}: {e}")
        if attempt < retries:
            time.sleep(min(2 ** attempt, 20))
    assert last_err is not None
    raise last_err
