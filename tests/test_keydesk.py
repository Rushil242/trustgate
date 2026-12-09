"""Phase 5.3 and 5.4: the key desk. Each request is an action: decision,
receipt, forward, effect. With the witness off, nothing leaves the machine."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.parse
import urllib.request

import pytest

from tests.test_receipt_rule import _room
from trustgate.core.audit import AuditLedger
from trustgate.core.config import KeyDeskRoute
from trustgate.guardroom.keydesk import KeyDesk, make_server

TOKEN = "ghp_realtoken_0123456789abcdef"

POLICY = """version: 1
principles:
  - id: no-deletes-upstream
    statement: "The agent may not delete anything through the key desk."
    enforcement: deterministic
    match:
      action_type: [network]
      any_pattern: ["^DELETE "]
    effect: block
"""


class Upstream:
    def __init__(self, status=200, body=b'{"ok": true}', echo=False):
        self.calls: list[tuple[str, str, dict, bytes]] = []
        self.status, self.body, self.echo = status, body, echo

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url, dict(headers), body))
        data = self.body + (headers.get("Authorization", "").encode() if self.echo else b"")
        return self.status, {"Content-Type": "application/json", "Set-Cookie": "s=1"}, data, ""


def _desk(tmp_path, mode="required", upstream=None, cloud=None, policy=POLICY):
    room, cloud = _room(tmp_path, mode=mode, cloud=cloud)
    if policy:
        assert room.handle({"op": "policy-install", "policy_text": policy, "by": "test"},
                           caller_uid=0, admin=True)["ok"]
    token = tmp_path / "github.token"
    token.write_text(TOKEN + "\n")
    token.chmod(0o600)
    room.cfg.keydesk.routes["github"] = KeyDeskRoute(upstream="https://api.github.com",
                                                     token_file=str(token))
    upstream = upstream or Upstream()
    return KeyDesk(room, forward=upstream), room, cloud, upstream


def _lines(room):
    return AuditLedger(room.ledger.path).read_all()


def test_an_allowed_request_is_decided_witnessed_forwarded_and_recorded(tmp_path):
    desk, room, cloud, up = _desk(tmp_path)
    status, headers, body = desk.handle(
        "GET", "/github/repos/acme/app/issues?state=open",
        {"Authorization": "Bearer agent-made-this-up", "Accept": "application/json"}, b"")
    assert (status, body) == (200, b'{"ok": true}')
    assert "Set-Cookie" not in headers
    method, url, sent, _ = up.calls[0]
    assert (method, url) == ("GET", "https://api.github.com/repos/acme/app/issues?state=open")
    assert sent["Authorization"] == f"Bearer {TOKEN}"  # the desk's token, not the agent's
    assert sent["Accept"] == "application/json"

    lines = _lines(room)
    effect = next(e for e in lines if e.get("kind") == "effect")
    decision = next(e for e in lines if e.get("kind", "decision") == "decision"
                    and e["request_id"] == effect["request_id"])
    assert decision["action_redacted"].startswith("GET https://api.github.com/repos/acme")
    assert decision["effect"] == "allow"
    assert effect["status"] == 200 and effect["desk"] == "github"
    assert effect["seq"] > decision["seq"]
    # The receipt the desk held was for this very decision line.
    assert effect["witnessed"]["seq"] == decision["seq"]
    assert decision["seq"] in cloud.held
    # The token is nowhere in the log.
    assert TOKEN not in room.ledger.path.read_text()


def test_with_the_witness_off_nothing_leaves_the_machine(tmp_path):
    for mode in ("off", "budget"):
        desk, room, _, up = _desk(tmp_path / mode, mode=mode)
        status, _, body = desk.handle("GET", "/github/user", {}, b"")
        assert status == 503 and b"no receipt, no action" in body
        assert up.calls == []


def test_with_the_witness_down_nothing_leaves_the_machine(tmp_path):
    desk, room, cloud, up = _desk(tmp_path)
    cloud.down = True
    status, _, body = desk.handle("GET", "/github/user", {}, b"")
    assert status == 403 and b"receipt" in body
    assert up.calls == []
    assert not any(e.get("kind") == "effect" for e in _lines(room))


def test_a_withheld_receipt_stops_the_forward(tmp_path):
    desk, room, cloud, up = _desk(tmp_path)
    cloud.withhold = True
    status, _, _ = desk.handle("GET", "/github/user", {}, b"")
    assert status == 403 and up.calls == []


def test_the_policy_applies_to_desk_requests(tmp_path):
    desk, room, _, up = _desk(tmp_path)
    status, _, body = desk.handle("DELETE", "/github/repos/acme/app", {}, b"")
    assert status == 403 and b"may not delete" in body
    assert up.calls == []


def test_unknown_route_and_big_body(tmp_path):
    desk, room, _, up = _desk(tmp_path)
    assert desk.handle("GET", "/stripe/v1/charges", {}, b"")[0] == 404
    room.cfg.keydesk.max_body = 10
    assert desk.handle("POST", "/github/x", {}, b"x" * 11)[0] == 413
    assert up.calls == []


def test_an_upstream_that_echoes_the_token_does_not_hand_it_over(tmp_path):
    desk, room, _, up = _desk(tmp_path, upstream=Upstream(echo=True))
    status, _, body = desk.handle("GET", "/github/user", {}, b"")
    assert status == 502 and TOKEN.encode() not in body
    effect = next(e for e in _lines(room) if e.get("kind") == "effect")
    assert effect["status"] == 200 and "withheld" in effect["error"]
    assert TOKEN not in room.ledger.path.read_text()


def test_a_missing_token_file_is_recorded_not_forwarded(tmp_path):
    desk, room, _, up = _desk(tmp_path)
    (tmp_path / "github.token").unlink()
    assert desk.handle("GET", "/github/user", {}, b"")[0] == 500
    assert up.calls == []
    effect = next(e for e in _lines(room) if e.get("kind") == "effect")
    assert effect["status"] == 0 and "token file" in effect["error"]


def test_the_http_server_listens_on_loopback_only(tmp_path):
    desk, room, _, up = _desk(tmp_path)
    server = make_server(desk, 0)
    try:
        host, port = server.server_address
        assert host == "127.0.0.1"
        import threading

        threading.Thread(target=server.serve_forever, daemon=True).start()
        req = urllib.request.Request(f"http://127.0.0.1:{port}/github/user",
                                     headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            assert resp.status == 200 and json.loads(resp.read()) == {"ok": True}
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("path", ["/github/../../etc", "/github/@evil.example/x"])
def test_the_upstream_host_is_fixed_by_the_route(tmp_path, path):
    desk, room, _, up = _desk(tmp_path)
    desk.handle("GET", path, {}, b"")
    for _, url, _, _ in up.calls:
        assert url.startswith("https://api.github.com/")


# -- check 6 of the offline verifier -------------------------------------------

signing = pytest.importorskip("trustgate.core.signing")


@pytest.fixture
def desk_bundle(tmp_path):
    from trustgate.core import bundle
    from trustgate.core.receipts import DEFAULT_LOG_NAME

    desk, room, cloud, up = _desk(tmp_path)
    for path in ("/github/user", "/github/repos/acme/app"):
        assert desk.handle("GET", path, {}, b"")[0] == 200
    assert desk.handle("DELETE", "/github/repos/acme/app", {}, b"")[0] == 403
    room.syncer.push_now()
    signer = room.ledger.signer
    out = tmp_path / "evidence.tgz"
    bundle.make(room.ledger.path, out, state_dir=room.state,
                public_keys={signer.key_id: signer.public_b64}, log_key=cloud.key.public_b64)
    keys = {"machine_keys": {signer.key_id: signer.public_b64},
            "log_keys": {DEFAULT_LOG_NAME: cloud.key.public_b64}}
    return {"path": out, "keys": keys, "cloud": cloud}


def test_the_bundle_shows_request_receipt_and_effect_and_passes(desk_bundle):
    from trustgate.core import verify_bundle as vb

    report = vb.verify(desk_bundle["path"], **desk_bundle["keys"],
                       heads=[desk_bundle["cloud"].head_note()])
    text = vb.to_text(report)
    six = report.checks[5]
    assert report.ok, text
    assert six.status == vb.PASS and "2 of 2 effects followed a witnessed allow" in six.summary
    assert report.checks[3].status == vb.PASS, text  # desk decisions replay too


def _six(desk_bundle, change):
    from trustgate.core import verify_bundle as vb

    files = vb.read_bundle(desk_bundle["path"])
    entries = [json.loads(x) for x in files["entries.jsonl"].decode().splitlines()]
    change(entries, files)
    return vb._check_key_desk(entries, files)


def _first(entries, kind):
    return next(e for e in entries if e.get("kind", "decision") == kind
                and (kind != "decision" or e["principal"]["id"].startswith("keydesk:")))


def test_check6_effect_with_no_decision_fails(desk_bundle):
    def change(entries, files):
        eff = _first(entries, "effect")
        entries.remove(next(e for e in entries if e.get("request_id") == eff["request_id"]
                            and e.get("kind", "decision") == "decision"))
    c = _six(desk_bundle, change)
    assert c.status == "FAIL" and any("no key desk decision" in p for p in c.problems)


def test_check6_effect_after_a_block_fails(desk_bundle):
    def change(entries, files):
        eff = _first(entries, "effect")
        d = next(e for e in entries if e.get("request_id") == eff["request_id"]
                 and e.get("kind", "decision") == "decision")
        d["effect"] = "block"
    c = _six(desk_bundle, change)
    assert c.status == "FAIL" and any("not allowed" in p for p in c.problems)


def test_check6_effect_after_the_receipt_rule_refused_fails(desk_bundle):
    def change(entries, files):
        eff = _first(entries, "effect")
        entries.insert(entries.index(eff), {
            "kind": "resolution", "seq": eff["seq"] - 0.5, "request_id": eff["request_id"],
            "outcome": "denied", "approver": {"id": "trustgate-witness"}})
    c = _six(desk_bundle, change)
    assert c.status == "FAIL" and any("receipt rule refused" in p for p in c.problems)


def test_check6_a_wrong_receipt_fails(desk_bundle):
    def change(entries, files):
        _first(entries, "effect")["witnessed"]["index"] += 1
    c = _six(desk_bundle, change)
    assert c.status == "FAIL" and any("does not match" in p for p in c.problems)


def test_check6_an_effect_witnessed_before_its_receipt_existed_fails(desk_bundle):
    def change(entries, files):
        _first(entries, "effect")["witnessed"]["tree_size"] = 10**6
    c = _six(desk_bundle, change)
    assert c.status == "FAIL" and any("before the receipt" in p for p in c.problems)


def test_check6_an_allow_with_no_effect_is_not_proven(desk_bundle):
    def change(entries, files):
        entries.remove(_first(entries, "effect"))
    c = _six(desk_bundle, change)
    assert c.status == "NOT PROVEN" and any("no effect was recorded" in p for p in c.problems)


def test_the_desk_checks_the_receipt_itself_even_if_the_gate_lets_it_through(tmp_path):
    desk, room, cloud, up = _desk(tmp_path)
    cloud.withhold = True
    room.syncer.gate = lambda *a, **k: None  # a gate with a bug
    status, _, body = desk.handle("GET", "/github/user", {}, b"")
    assert status == 403 and b"no witness receipt" in body
    assert up.calls == []


def test_a_token_in_the_url_is_not_written_to_the_log(tmp_path):
    desk, room, _, up = _desk(tmp_path)
    leaked = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    # The secret guard refuses it: a token pasted by the agent never goes out.
    assert desk.handle("GET", f"/github/user?access_token={leaked}", {}, b"")[0] == 403
    assert up.calls == []
    assert leaked not in room.ledger.path.read_text()
    # And an effect line redacts its URL on its own, too.
    room.ledger.write_effect("r1", "github", "GET", f"https://api.github.com/u?t={leaked}", 200)
    assert leaked not in room.ledger.path.read_text()


def test_check6_an_effect_before_its_decision_fails(desk_bundle):
    def change(entries, files):
        eff = _first(entries, "effect")
        d = next(e for e in entries if e.get("request_id") == eff["request_id"]
                 and e.get("kind", "decision") == "decision")
        d["seq"] = eff["seq"] + 1
    c = _six(desk_bundle, change)
    assert c.status == "FAIL" and any("no key desk decision before it" in p for p in c.problems)


def test_check6_another_lines_receipt_does_not_count(desk_bundle):
    from trustgate.core import verify_bundle as vb

    def change(entries, files):
        eff = _first(entries, "effect")
        receipts = {int(r["seq"]): r for r in vb._lines(files["receipts.jsonl"])}
        other = next(s for s in receipts if s != eff["witnessed"]["seq"] and s < eff["seq"])
        eff["witnessed"].update(seq=other, index=int(receipts[other]["index"]))
    c = _six(desk_bundle, change)
    assert c.status == "FAIL" and any("not for the allow" in p for p in c.problems)


# -- live: the daemon starts the desk; the real forwarder; no redirects --------


def test_live_desk_through_the_daemon_with_the_real_forwarder(tmp_path):
    import shutil
    import socket
    import tempfile
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from pathlib import Path

    from tests.test_receipt_rule import FakeCloud
    from trustgate.core.config import Config
    from trustgate.guardroom import daemon

    seen: list[tuple[str, str]] = []

    class Api(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append((self.path, self.headers.get("Authorization", "")))
            if self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/steal")
                self.end_headers()
                return
            data = b'{"login": "acme-bot"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    api = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    cloud = FakeCloud()
    cfg = Config()
    cfg.cloud.url, cfg.cloud.api_key, cfg.cloud.machine = "http://cloud.test", "tgk_x", "m1"
    cfg.cloud.log_key = cloud.key.public_b64
    cfg.witness.mode, cfg.witness.heartbeat_seconds = "required", 0
    token = tmp_path / "token"
    token.write_text(TOKEN)
    token.chmod(0o600)
    cfg.keydesk.port = port
    cfg.keydesk.routes["github"] = KeyDeskRoute(
        upstream=f"http://127.0.0.1:{api.server_address[1]}", token_file=str(token))
    run = Path(tempfile.mkdtemp(prefix="tg-", dir="/tmp"))
    servers = daemon.serve(tmp_path / "state", run, cfg, transport=cloud)
    desk = servers[0].room.keydesk
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/github/user", timeout=10) as r:
            assert json.loads(r.read()) == {"login": "acme-bot"}
        opener = urllib.request.build_opener(_NoFollow)
        try:
            opener.open(f"http://127.0.0.1:{port}/github/redir", timeout=10)
            raise AssertionError("expected the 302 to come back to the agent")
        except urllib.error.HTTPError as exc:
            assert exc.code == 302
        # The upstream saw the desk's token, and nothing followed the redirect.
        assert seen == [("/user", f"Bearer {TOKEN}"), ("/redir", f"Bearer {TOKEN}")]
        cfg.witness.mode = "off"
        with pytest.raises(urllib.error.HTTPError) as off:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/github/user", timeout=10)
        assert off.value.code == 503 and len(seen) == 2
    finally:
        for server in (*servers, desk, api):
            server.shutdown()
            server.server_close()
        shutil.rmtree(run, ignore_errors=True)


class _NoFollow(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


# -- after the third-person review ---------------------------------------------


@pytest.mark.parametrize("path", [
    "/github/../private", "/github/repos/acme/../private", "/github/%2e%2e/private",
    "/github/repos%2Facme", "/github/app#/../private", "/github/a//b", "/github/a/./b",
    "/github/a\\b", "/github/a b", "/github/a%00b",
])
def test_paths_that_could_be_folded_differently_are_refused(tmp_path, path):
    desk, room, _, up = _desk(tmp_path)
    status, _, _ = desk.handle("GET", path, {}, b"")
    assert status == 400 and up.calls == []


def test_ordinary_paths_and_queries_still_work(tmp_path):
    desk, room, _, up = _desk(tmp_path)
    assert desk.handle("GET", "/github/repos/acme/app/issues?state=open&per_page=5",
                       {}, b"")[0] == 200
    assert desk.handle("GET", "/github/search/code?q=a%20b", {}, b"")[0] == 200


def test_only_listed_headers_go_upstream_and_the_gate_sees_them(tmp_path):
    desk, room, _, up = _desk(tmp_path)
    desk.handle("POST", "/github/repos/acme/app/issues",
                {"X-HTTP-Method-Override": "DELETE", "Content-Type": "application/json",
                 "X-Api-Key": "k", "Cookie": "c"}, b"{}")
    _, _, sent, _ = up.calls[0]
    assert "X-HTTP-Method-Override" not in sent and "Cookie" not in sent
    assert sent["Content-Type"] == "application/json"
    # The decided request names the headers that were forwarded, and only those.
    decision = next(e for e in _lines(room) if e.get("kind", "decision") == "decision"
                    and "POST" in e["action_redacted"])
    assert "Content-Type: application/json" in decision["action_redacted"]
    assert "Override" not in decision["action_redacted"]


def test_a_token_file_others_can_read_is_not_used(tmp_path):
    desk, room, _, up = _desk(tmp_path)
    (tmp_path / "github.token").chmod(0o644)
    assert desk.handle("GET", "/github/user", {}, b"")[0] == 500
    assert up.calls == []
    effect = next(e for e in _lines(room) if e.get("kind") == "effect")
    assert "readable by other users" in effect["error"]


def test_a_token_echoed_in_a_header_is_withheld(tmp_path):
    class Leaky(Upstream):
        def __call__(self, method, url, headers, body, timeout):
            self.calls.append((method, url, dict(headers), body))
            return 302, {"Location": "https://x/?t=" + headers["Authorization"]}, b"", ""

    desk, room, _, up = _desk(tmp_path, upstream=Leaky())
    status, headers, body = desk.handle("GET", "/github/user", {}, b"")
    assert status == 502 and TOKEN not in json.dumps(headers) and TOKEN.encode() not in body


def _raw_http(port, request: bytes) -> bytes:
    import socket

    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(request)
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    return data


@pytest.fixture
def served(tmp_path):
    import threading

    desk, room, _, up = _desk(tmp_path)
    server = make_server(desk, 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], up
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("extra, code", [
    (b"Host: evil.example\r\n", b"403"),
    (b"Host: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\n", b"403"),
    (b"Host: 127.0.0.1:{port}\r\nSec-Fetch-Mode: no-cors\r\n", b"403"),
    (b"Host: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n", b"411"),
])
def test_browsers_rebinding_and_chunked_bodies_are_refused(served, extra, code):
    port, up = served
    extra = extra.replace(b"{port}", str(port).encode())
    reply = _raw_http(port, b"POST /github/x HTTP/1.1\r\n" + extra +
                      b"Content-Type: text/plain\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
    assert reply.split(b" ")[1] == code
    assert up.calls == []


def test_a_proper_local_call_is_served(served):
    port, up = served
    reply = _raw_http(port, f"GET /github/user HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"
                      .encode())
    assert reply.split(b" ")[1] == b"200" and len(up.calls) == 1


def test_check6_an_effect_for_a_different_url_fails(desk_bundle):
    def change(entries, files):
        _first(entries, "effect")["url"] = "https://api.github.com/repos/acme/private"
    c = _six(desk_bundle, change)
    assert c.status == "FAIL" and any("not for the request" in p for p in c.problems)


def test_check6_two_effects_for_one_allow_fail(desk_bundle):
    def change(entries, files):
        eff = _first(entries, "effect")
        entries.append({**eff, "seq": entries[-1]["seq"] + 1})
    c = _six(desk_bundle, change)
    assert c.status == "FAIL" and any("second effect" in p for p in c.problems)


class EncodedEcho(Upstream):
    def __init__(self, encode):
        super().__init__()
        self.encode = encode

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url, dict(headers), body))
        return 200, {"Content-Type": "application/json"}, self.encode(TOKEN), ""


@pytest.mark.parametrize("name,encode", [
    ("base64", lambda t: b'{"auth": "' + base64.b64encode(t.encode()) + b'"}'),
    ("base64 inside Basic", lambda t: b"Basic " + base64.b64encode(b"user:" + t.encode())),
    ("urlsafe base64 offset 1", lambda t: base64.urlsafe_b64encode(b"x" + t.encode())),
    ("hex upper", lambda t: t.encode().hex().upper().encode()),
    ("url-encoded", lambda t: urllib.parse.quote("tok=" + t + "/x", safe="").encode()),
    ("json-escaped", lambda t: json.dumps({"t": t + "/"}).encode()),
])
def test_an_encoded_echo_of_the_token_is_withheld(tmp_path, name, encode):
    desk, room, _, _ = _desk(tmp_path, upstream=EncodedEcho(encode))
    status, _, body = desk.handle("GET", "/github/user", {}, b"")
    assert status == 502, name
    effect = next(e for e in _lines(room) if e.get("kind") == "effect")
    assert "withheld" in effect["error"]


def test_an_ordinary_answer_is_not_mistaken_for_an_echo(tmp_path):
    body = json.dumps({"login": "octo", "id": 1, "blob": base64.b64encode(b"x" * 300).decode()})
    desk, _, _, _ = _desk(tmp_path, upstream=Upstream(body=body.encode()))
    assert desk.handle("GET", "/github/user", {}, b"")[0] == 200


SPECIAL = "AKIAab/c+d=ef/0123456789+xyz=="  # AWS-style: has / + =


@pytest.mark.parametrize("name,encode", [
    ("quote default safe", lambda t: urllib.parse.quote(t).encode()),
    ("quote_plus", lambda t: urllib.parse.quote_plus(t).encode()),
    ("lowercase percent", lambda t: urllib.parse.quote(t, safe="").lower().encode()),
    ("json slash escape", lambda t: json.dumps({"k": t}).replace("/", "\\/").encode()),
    ("json unicode escape", lambda t: ('{"k": "' + "".join(f"\\u{ord(c):04x}" for c in t)
                                       + '"}').encode()),
    ("html entities", lambda t: t.replace("+", "&#43;").replace("/", "&#x2f;").encode()),
    ("mime base64 lines", lambda t: base64.encodebytes(b"x" * 50 + t.encode() * 3)),
])
def test_an_escaped_echo_of_a_token_with_special_characters_is_withheld(
        tmp_path, name, encode):
    desk, room, _, _ = _desk(tmp_path, upstream=EncodedEcho(lambda _t: encode(SPECIAL)))
    (tmp_path / "github.token").write_text(SPECIAL + "\n")
    assert desk.handle("GET", "/github/user", {}, b"")[0] == 502, name


def test_a_compressed_answer_is_withheld_because_it_cannot_be_checked(tmp_path):
    import gzip

    class Gzipped(Upstream):
        def __call__(self, method, url, headers, body, timeout):
            return 200, {"Content-Encoding": "gzip"}, gzip.compress(TOKEN.encode()), ""

    desk, room, _, _ = _desk(tmp_path, upstream=Gzipped())
    assert desk.handle("GET", "/github/user", {}, b"")[0] == 502
    effect = next(e for e in _lines(room) if e.get("kind") == "effect")
    assert "gzip-encoded" in effect["error"]


def test_a_token_too_short_to_check_is_refused(tmp_path):
    desk, room, _, up = _desk(tmp_path)
    (tmp_path / "github.token").write_text("ab12\n")
    assert desk.handle("GET", "/github/user", {}, b"")[0] == 500
    assert up.calls == []
    effect = next(e for e in _lines(room) if e.get("kind") == "effect")
    assert "shorter than 16" in effect["error"]
