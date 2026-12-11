"""The key desk: the only road from the agent to an API that needs a token.

The agent never holds the token. It calls

    http://127.0.0.1:8787/github/repos/acme/app/issues

and the desk, running inside the guard room as its own OS user:

  1. turns the request into an action (network, tool "KeyDesk") and decides
     it like any other, under the same policy;
  2. waits for the witness receipt on that decision (no receipt, no action);
     the desk refuses to forward at all unless `[witness] mode = "required"`;
  3. adds the real token, read from a file only the guard room can read, and
     forwards to the route's upstream, without following redirects (a
     redirect would carry the token to another host);
  4. writes an `effect` line: status, size and hash of the response, and the
     receipt it held. The token is never written anywhere.

The fence (`trustgate sandbox-config`) blocks the upstream host for the agent,
so going around the desk fails at the operating system.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from trustgate.core.models import Action, ActionRequest, ActionType, Context

TOOL = "KeyDesk"
# Only these request headers go upstream. Everything else is dropped: auth
# (the desk sets its own), hop-by-hop headers, and anything that could change
# what the request means without the gate seeing it (X-HTTP-Method-Override).
FORWARD_HEADERS = {"accept", "content-type", "user-agent", "if-none-match",
                   "if-modified-since", "x-github-api-version"}
_PASS_BACK = {"content-type", "etag", "last-modified", "link", "location", "retry-after",
              "x-ratelimit-remaining", "x-ratelimit-reset"}
MAX_CONCURRENT = 16
_BAD_ESCAPES = ("%2e", "%2f", "%5c", "%00")


def path_problem(rest: str) -> str:
    """Why a request path cannot be forwarded as decided, or "".

    The URL the gate decides on must be the URL that leaves the machine. So
    nothing a server or client might fold differently is allowed: dot
    segments, empty segments, encoded dots or slashes, backslashes, fragments,
    spaces and control characters.
    """
    path, _, query = rest.partition("?")
    if "#" in rest or "\\" in rest:
        return "fragments and backslashes are not allowed"
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in rest):
        return "spaces and control characters are not allowed"
    low = path.lower()
    if any(e in low for e in _BAD_ESCAPES):
        return "encoded dots, slashes or backslashes are not allowed in the path"
    if path and any(seg in ("", ".", "..") for seg in path.split("/")):
        return "empty, '.' and '..' path segments are not allowed"
    return ""


def caller_problem(headers: dict[str, str], port: int) -> str:
    """Why this HTTP caller is refused, or "". Browsers are never served."""
    low = {k.lower(): v for k, v in headers.items()}
    host = low.get("host", "")
    if host not in (f"127.0.0.1:{port}", f"localhost:{port}"):
        # A page that rebinds a DNS name to 127.0.0.1 sends its own name here.
        return "wrong Host header"
    if "origin" in low or any(k.startswith("sec-fetch-") for k in low):
        return "requests from a web page are not served"
    if "transfer-encoding" in low:
        return "send a Content-Length; chunked bodies are not accepted"
    return ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def urllib_forward(method: str, url: str, headers: dict[str, str], body: bytes,
                   timeout: float) -> tuple[int, dict[str, str], bytes, str]:
    """(status, headers, body, error). status 0 means it never got an answer."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, data=body or None, method=method, headers=headers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read(), ""
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read(), ""
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return 0, {}, b"", f"{type(exc).__name__}: {exc}"


def _json(status: int, message: str) -> tuple[int, dict[str, str], bytes]:
    return status, {"Content-Type": "application/json"}, \
        json.dumps({"trustgate": message}).encode() + b"\n"


class KeyDesk:
    def __init__(self, room, forward=urllib_forward):
        self.room = room
        self.forward = forward

    @property
    def cfg(self):
        return self.room.cfg.keydesk

    def handle(self, method: str, path: str, headers: dict[str, str], body: bytes
               ) -> tuple[int, dict[str, str], bytes]:
        name, _, rest = path.lstrip("/").partition("/")
        route = self.cfg.routes.get(name)
        if route is None:
            return _json(404, f"no route {name!r} at the key desk")
        if self.room.cfg.witness.mode != "required":
            return _json(503, "the key desk forwards only with [witness] mode = \"required\": "
                              "no receipt, no action")
        if len(body) > self.cfg.max_body:
            return _json(413, f"request body over {self.cfg.max_body} bytes")
        problem = path_problem(rest)
        if problem:
            return _json(400, problem)
        url = route.upstream.rstrip("/") + "/" + rest
        send = {k: v for k, v in headers.items() if k.lower() in FORWARD_HEADERS}
        shown = "".join(f"{k}: {v}\n"
                        for k, v in sorted(send.items(), key=lambda kv: kv[0].lower()))
        text = body.decode("utf-8", errors="replace")
        req = ActionRequest(
            surface="coding",
            action=Action(type=ActionType.network, tool=TOOL,
                          params={"method": method, "url": url, "desk": name, "headers": send,
                                  "body_sha256": hashlib.sha256(body).hexdigest()},
                          raw=f"{method} {url}\n{shown}{text}".rstrip()),
            context=Context(),
        )
        req.principal.id = "keydesk:127.0.0.1"

        out = self.room.decide_request(req, None)
        hook = out.get("response", {}).get("hookSpecificOutput", {})
        if hook.get("permissionDecision") != "allow":
            return _json(403, hook.get("permissionDecisionReason", "refused"))

        rid = req.request_id
        seq, want = self.room.ledger.answer_at.get(rid) or (
            self.room.ledger.seq_of.get(rid), self.room.ledger.hash_of.get(rid))
        receipt = self.room.syncer.receipt(seq) if seq is not None else None
        if receipt is None or receipt.get("entry_hash") != want:
            # The gate already insists on this in required mode; checked again
            # here because the effect line names the receipt it relied on.
            return _json(403, "no witness receipt for this request: no receipt, no action")
        witnessed = {"seq": int(seq), "index": int(receipt["index"]),
                     "tree_size": int(receipt["tree_size"])}

        try:
            token_path = Path(route.token_file)
            if token_path.stat().st_mode & 0o077:
                raise PermissionError("readable by other users")
            token = token_path.read_text(encoding="utf-8").strip()
            if len(token) < MIN_TOKEN:
                raise ValueError(f"shorter than {MIN_TOKEN} characters, so an echo of it "
                                 "could not be found reliably")
        except (OSError, ValueError) as exc:
            self.room.ledger.write_effect(rid, name, method, url, 0,
                                          error=f"token file unusable: {type(exc).__name__}: "
                                                f"{getattr(exc, 'strerror', None) or exc}",
                                          witnessed=witnessed)
            return _json(500, "the key desk cannot use its token for this route")
        send[route.header] = route.prefix + token
        status, got, data, error = self.forward(method, url, send, body, self.cfg.timeout)
        back = {k: v for k, v in got.items() if k.lower() in _PASS_BACK}
        encoding = next((str(v).strip().lower() for k, v in got.items()
                         if k.lower() == "content-encoding"), "")
        packed = encoding not in ("", "identity")
        echoed = packed or contains_token(token, data) or any(
            contains_token(token, str(v).encode()) for v in back.values())
        if packed:
            error = error or (f"response withheld from the agent: it is {encoding}-encoded, "
                              "so the desk cannot check it for the token")
        elif echoed:
            error = error or "response withheld from the agent: it contained the token"
        self.room.ledger.write_effect(
            rid, name, method, url, status,
            response_sha256=hashlib.sha256(data).hexdigest(), response_bytes=len(data),
            error=error, witnessed=witnessed)
        # The effect line gets its own receipt soon; no need to make the agent wait.
        threading.Thread(target=self.room.syncer.push_now, daemon=True).start()
        if echoed:
            # An upstream that echoes the token back would hand it to the agent.
            return _json(502, "the upstream's answer contained the token or could not be "
                              "checked for it, so it was withheld")
        if status == 0:
            return _json(502, "the upstream did not answer")
        return status, back, data


MIN_TOKEN = 16  # shorter tokens cannot be told apart from ordinary text in an answer
_JSON_ESCAPE = re.compile(rb"\\u([0-9a-fA-F]{4})")


def token_forms(token: str) -> list[bytes]:
    """The ways an upstream might send the token back: as is, hex, and base64 (standard
    and URL-safe) at any byte offset inside a longer value.

    For base64 the token is encoded behind 0, 1 and 2 filler bytes, and only the middle
    characters that depend on the token alone are kept, so a token in the middle of an
    encoded blob (for example a Basic header) still matches. URL, JSON and HTML escaping
    are undone on the answer instead (see `_views`), which covers every escaping style.
    """
    raw = token.encode()
    forms = {raw, raw.hex().encode()}
    for enc in (base64.b64encode, base64.urlsafe_b64encode):
        for pad in range(3):
            out = enc(b"\0" * pad + raw).rstrip(b"=")
            core = out[4 if pad else 0: len(out) - 4]
            if len(core) >= 12:
                forms.add(core)
    return sorted(f for f in forms if f)


def _views(data: bytes) -> list[bytes]:
    """The answer as is, and with each common escaping undone: line breaks removed
    (MIME or PEM base64), percent escapes in any case and `+` for space, JSON `\\/`
    and `\\uXXXX`, and HTML entities. Each view is also compared in lower case."""
    flat = data.replace(b"\r", b"").replace(b"\n", b"")
    views = {data, flat}
    for v in (data, flat):
        views.add(urllib.parse.unquote_to_bytes(v))
        views.add(urllib.parse.unquote_plus(v.decode("latin-1")).encode("latin-1"))
        unjson = _JSON_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)).encode("utf-8"),
                                  v.replace(b"\\/", b"/"))
        views.add(unjson)
        views.add(html.unescape(unjson.decode("latin-1")).encode("latin-1", "replace"))
    return list(views)


def contains_token(token: str, data: bytes) -> bool:
    if not token:
        return False
    forms = token_forms(token)
    for view in _views(data):
        low = view.lower()
        for form in forms:
            if form in view or form.lower() in low:
                return True
    return False


def make_server(desk: KeyDesk, port: int) -> ThreadingHTTPServer:
    """An HTTP server on 127.0.0.1 only. Never bind another address."""
    slots = threading.BoundedSemaphore(MAX_CONCURRENT)

    class Handler(BaseHTTPRequestHandler):
        server_version = "TrustGate-KeyDesk"
        timeout = 10  # a client that sends slowly is dropped, not waited for

        def _any(self):
            if not slots.acquire(blocking=False):
                self._send(*_json(503, "the key desk is busy"))
                return
            try:
                self._serve()
            finally:
                slots.release()

        def _serve(self):
            problem = caller_problem(dict(self.headers.items()), self.server.server_address[1])
            if problem:
                self._send(*_json(403 if "Host" in problem or "page" in problem else 411,
                                  problem))
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > desk.cfg.max_body:
                self._send(*_json(413, "request body too large"))
                return
            body = self.rfile.read(length) if length else b""
            self._send(*desk.handle(self.command, self.path, dict(self.headers.items()), body))

        def _send(self, status, headers, data):
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            self.close_connection = True

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _any

        def log_message(self, *args):  # the ledger is the log
            pass

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    return server
