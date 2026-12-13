from __future__ import annotations

import base64

import pytest

from wirescope.protocols.credentials import CredentialExtractor, mask_secret


def _ex(reveal: bool = True) -> CredentialExtractor:
    return CredentialExtractor(reveal=reveal)


@pytest.mark.parametrize(
    ("secret", "masked"),
    [("", ""), ("abc", "***"), ("abcd", "****"), ("Winter2026!", "W*********!"), ("hunter22", "h******2")],
)
def test_mask_secret(secret, masked):
    assert mask_secret(secret) == masked
    assert len(mask_secret(secret)) == len(secret)


def test_ftp_user_then_pass_in_separate_packets():
    ex = _ex()
    assert ex.extract(b"USER admin\r\n", "10.0.0.5", 40001, "10.0.0.21", 21, 1.0) == []
    [rec] = ex.extract(b"PASS Winter2026!\r\n", "10.0.0.5", 40001, "10.0.0.21", 21, 2.0)
    assert (rec.protocol, rec.kind, rec.username, rec.secret, rec.secret_length) == ("FTP", "USER/PASS", "admin", "Winter2026!", 11)


def test_ftp_pairing_is_per_connection():
    ex = _ex()
    ex.extract(b"USER alice\r\n", "10.0.0.5", 40001, "10.0.0.21", 21, 1.0)
    ex.extract(b"USER bob\r\n", "10.0.0.6", 40002, "10.0.0.21", 21, 1.0)
    [bob] = ex.extract(b"PASS b0b\r\n", "10.0.0.6", 40002, "10.0.0.21", 21, 2.0)
    [alice] = ex.extract(b"PASS al1ce\r\n", "10.0.0.5", 40001, "10.0.0.21", 21, 2.0)
    assert (bob.username, alice.username) == ("bob", "alice")


def test_ftp_anonymous_is_labelled():
    ex = _ex()
    ex.extract(b"USER anonymous\r\n", "10.0.0.5", 40001, "10.0.0.21", 21, 1.0)
    [rec] = ex.extract(b"PASS guest@example.com\r\n", "10.0.0.5", 40001, "10.0.0.21", 21, 2.0)
    assert rec.kind == "anonymous login"


def test_pop3_user_pass():
    ex = _ex()
    [rec] = ex.extract(b"USER mia\r\nPASS s3cret!\r\n", "10.0.0.5", 40001, "10.0.0.25", 110, 1.0)
    assert (rec.protocol, rec.username, rec.secret) == ("POP3", "mia", "s3cret!")


def test_imap_login_plain_and_quoted():
    ex = _ex()
    [a] = ex.extract(b"a001 LOGIN joe pa55word\r\n", "10.0.0.5", 1, "10.0.0.9", 143, 1.0)
    [b] = ex.extract(b'a002 LOGIN "joe" "pa55 word"\r\n', "10.0.0.5", 1, "10.0.0.9", 143, 1.0)
    assert (a.username, a.secret) == ("joe", "pa55word")
    assert (b.username, b.secret) == ("joe", "pa55 word")


def test_smtp_auth_plain():
    token = base64.b64encode(b"\x00mailer@corp.example\x00Sm7pP4ss").decode()
    [rec] = _ex().extract(f"AUTH PLAIN {token}\r\n".encode(), "10.0.0.5", 1, "10.0.0.9", 587, 1.0)
    assert (rec.protocol, rec.kind, rec.username, rec.secret) == ("SMTP", "AUTH PLAIN", "mailer@corp.example", "Sm7pP4ss")


def test_http_basic_auth_any_port_and_masked_by_default():
    token = base64.b64encode(b"admin:password").decode()
    req = f"GET /admin HTTP/1.1\r\nHost: intranet\r\nAuthorization: Basic {token}\r\n\r\n".encode()
    [rec] = _ex(reveal=False).extract(req, "10.0.0.5", 50000, "10.0.0.80", 8888, 1.0)
    assert (rec.protocol, rec.kind, rec.username) == ("HTTP", "Basic auth", "admin")
    assert rec.secret == "p******d" and rec.masked and rec.secret_length == 8


def test_http_form_post():
    body = b"username=alice&password=Spr1ng%212026&remember=on"
    req = b"POST /login HTTP/1.1\r\nHost: shop\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 49\r\n\r\n" + body
    [rec] = _ex().extract(req, "10.0.0.5", 50000, "10.0.0.80", 80, 1.0)
    assert (rec.kind, rec.username, rec.secret) == ("form POST", "alice", "Spr1ng!2026")


@pytest.mark.parametrize(
    "payload",
    [
        b"GET /search?password=x HTTP/1.1\r\nHost: a\r\n\r\n",  # GET query: not a login form
        b"POST /api HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"password\":\"x\"}",
        b"POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nusername=a&password=",
        b"GET / HTTP/1.1\r\nAuthorization: Basic !!!notbase64!!!\r\n\r\n",
        b"GET / HTTP/1.1\r\nAuthorization: Bearer eyJhbGciOi\r\n\r\n",
        b"\x00\x01\x02 random bytes \xff",
        b"",
    ],
)
def test_no_false_credentials(payload):
    assert _ex().extract(payload, "10.0.0.5", 1, "10.0.0.80", 80, 1.0) == []


def test_pending_table_is_bounded():
    ex = _ex()
    ex.MAX_PENDING = 5
    for i in range(50):
        ex.extract(b"USER u\r\n", "10.0.0.5", i, "10.0.0.21", 21, 1.0)
    assert len(ex._pending) == 5
