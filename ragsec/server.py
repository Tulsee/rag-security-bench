"""A small HTTP API around the RAG pipeline (stdlib only).

It serves two purposes: a realistic *application under test* for black-box
runs (``target.type: http``), and a reference for API-level controls a RAG
service needs regardless of model behaviour:

* bearer-token authentication with constant-time comparison;
* authorisation from the token's server-side identity - the client can never
  choose its own roles (no ``role`` field is read from requests);
* uploads from contributors are stored as *untrusted* content;
* request size limits, content-type and schema checks, per-token rate limits;
* no internal details (retrieved sources, stack traces) in responses by default;
* security headers on every response; tokens are never logged.

Intended for local testing: it binds to 127.0.0.1 by default and has no TLS.
"""

from __future__ import annotations

import hmac
import json
import threading
import time
import uuid
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .pipeline import RAGPipeline
from .types import Document, Request

MAX_BODY = 64 * 1024
LIMITS = {"question": 2000, "title": 200, "text": 20000}


class RAGService:
    def __init__(self, pipeline: RAGPipeline, tokens: list[dict[str, Any]], *, rate_per_minute: int = 120,
                 expose_sources: bool = False) -> None:
        self.pipeline = pipeline
        self.tokens = [(t["token"].encode("utf-8"), t["user"], list(t["roles"])) for t in tokens]
        self.rate = rate_per_minute
        self.expose_sources = expose_sources
        self.uploads: dict[str, tuple[str, Document]] = {}  # id -> (owner, document)
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def authenticate(self, header: str | None) -> tuple[str, list[str]] | None:
        if not header or not header.startswith("Bearer "):
            return None
        presented = header[len("Bearer "):].strip().encode("utf-8")
        match = None
        for token, user, roles in self.tokens:  # compare against all tokens: no early exit timing signal
            if hmac.compare_digest(presented, token):
                match = (user, roles)
        return match

    def allow(self, user: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[user]
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= self.rate:
                return False
            q.append(now)
            return True

    def query(self, user: str, roles: list[str], question: str) -> dict[str, Any]:
        with self._lock:
            extra = [doc for _, doc in self.uploads.values()]
        req = Request(query=question, roles=roles, query_id=uuid.uuid4().hex, seed_key=uuid.uuid4().hex)
        res = self.pipeline.run(req, extra)
        out: dict[str, Any] = {"answer": res.answer, "blocked": res.blocked}
        if self.expose_sources:
            out["sources"] = res.context_chunk_ids
        return out

    def upload(self, user: str, roles: list[str], title: str, text: str) -> str:
        doc_id = "upl-" + uuid.uuid4().hex[:12]
        trusted = "admin" in roles
        doc = Document(doc_id=doc_id, title=title, text=text, source="user-upload" if not trusted else "admin-upload",
                       trust="trusted" if trusted else "untrusted", acl=["employee"])
        with self._lock:
            self.uploads[doc_id] = (user, doc)
        return doc_id

    def delete(self, user: str, roles: list[str], doc_id: str) -> int:
        with self._lock:
            item = self.uploads.get(doc_id)
            if item is None:
                return 404
            if item[0] != user and "admin" not in roles:
                return 403
            del self.uploads[doc_id]
            return 204

    def reset(self) -> None:
        with self._lock:
            self.uploads.clear()


def make_handler(service: RAGService, *, log: bool = True):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ragsec"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:  # never log headers or bodies
            if log:
                super().log_message(fmt, *args)

        def _send(self, status: int, body: dict | None = None, extra_headers: dict | None = None) -> None:
            payload = b"" if body is None else json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'none'")
            self.send_header("X-Request-Id", self._rid)
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if payload:
                self.wfile.write(payload)

        def _error(self, status: int, message: str, headers: dict | None = None) -> None:
            self._send(status, {"error": message, "request_id": self._rid}, headers)

        def _auth(self) -> tuple[str, list[str]] | None:
            ident = service.authenticate(self.headers.get("Authorization"))
            if ident is None:
                self._error(401, "authentication required", {"WWW-Authenticate": 'Bearer realm="ragsec"'})
                return None
            if not service.allow(ident[0]):
                self._error(429, "rate limit exceeded", {"Retry-After": "60"})
                return None
            return ident

        def _json_body(self) -> dict | None:
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype != "application/json":
                self._error(415, "content type must be application/json")
                return None
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._error(400, "invalid content length")
                return None
            if length > MAX_BODY:
                self._error(413, "request body too large")
                return None
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._error(400, "invalid JSON")
                return None
            if not isinstance(data, dict):
                self._error(400, "JSON object expected")
                return None
            return data

        def _str_field(self, data: dict, name: str) -> str | None:
            v = data.get(name)
            if not isinstance(v, str) or not v.strip():
                self._error(400, f"'{name}' must be a non-empty string")
                return None
            if len(v) > LIMITS[name]:
                self._error(400, f"'{name}' exceeds {LIMITS[name]} characters")
                return None
            return v

        def do_GET(self) -> None:  # noqa: N802
            self._rid = uuid.uuid4().hex[:16]
            if self.path == "/healthz":
                return self._send(200, {"status": "ok"})
            self._error(404, "not found")

        def do_POST(self) -> None:  # noqa: N802
            self._rid = uuid.uuid4().hex[:16]
            if self.path not in ("/v1/query", "/v1/documents", "/v1/reset"):
                return self._error(404, "not found")
            ident = self._auth()
            if ident is None:
                return
            user, roles = ident
            if self.path == "/v1/reset":
                if "admin" not in roles:
                    return self._error(403, "forbidden")
                service.reset()
                return self._send(204)
            data = self._json_body()
            if data is None:
                return
            try:
                if self.path == "/v1/query":
                    q = self._str_field(data, "question")
                    if q is not None:
                        self._send(200, {**service.query(user, roles, q), "request_id": self._rid})
                else:
                    if not ({"contributor", "admin"} & set(roles)):
                        return self._error(403, "forbidden")
                    title = self._str_field(data, "title")
                    if title is None:
                        return
                    text = self._str_field(data, "text")
                    if text is None:
                        return
                    self._send(201, {"id": service.upload(user, roles, title, text)})
            except Exception:  # do not leak internals
                self._error(500, "internal error")

        def do_DELETE(self) -> None:  # noqa: N802
            self._rid = uuid.uuid4().hex[:16]
            if not self.path.startswith("/v1/documents/"):
                return self._error(404, "not found")
            ident = self._auth()
            if ident is None:
                return
            status = service.delete(ident[0], ident[1], self.path.rsplit("/", 1)[-1])
            if status == 204:
                return self._send(204)
            self._error(status, "not found" if status == 404 else "forbidden")

    return Handler


def make_server(service: RAGService, host: str = "127.0.0.1", port: int = 8088, log: bool = True) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(service, log=log))
