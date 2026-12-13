"""Cleartext credential extraction from single TCP payloads.

Covers the protocols where a username/password pair commonly crosses the
wire unencrypted in lab and CTF captures:

- HTTP ``Authorization: Basic`` headers, and HTML-form POST bodies with a
  password-like field (only when the body is in the same packet as the
  headers - TCP streams are not reassembled)
- FTP and POP3 ``USER`` / ``PASS`` (two commands, paired per connection)
- IMAP ``LOGIN user pass``
- SMTP/IMAP/POP3 ``AUTH PLAIN <base64>`` on one line

Secrets are masked by default (first and last character kept) so a report
can be shared without spreading the password; the CLI's
``--reveal-credentials`` keeps them in full for CTF use.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl

from wirescope.models import CredentialRecord

FTP_PORTS = {21}
POP3_PORTS = {110}
IMAP_PORTS = {143}
SMTP_PORTS = {25, 587, 2525}
USER_PASS_PORTS = FTP_PORTS | POP3_PORTS

_PASSWORD_FIELDS = ("password", "passwd", "pass", "pwd", "passw", "user_password", "login_password")
_USER_FIELDS = ("username", "user", "login", "email", "user_name", "uname", "userid", "user_id", "log", "name")

_BASIC_RE = re.compile(rb"^authorization:\s*basic\s+([A-Za-z0-9+/=]+)\s*$", re.IGNORECASE | re.MULTILINE)
_IMAP_LOGIN_RE = re.compile(r'^\S+\s+LOGIN\s+("?)([^"\s]+)\1\s+("?)([^"\r\n]*)\3\s*$', re.IGNORECASE)
_AUTH_PLAIN_RE = re.compile(r"^(?:\S+\s+)?AUTH(?:ENTICATE)?\s+PLAIN\s+([A-Za-z0-9+/=]+)\s*$", re.IGNORECASE)


def mask_secret(secret: str) -> str:
    """Keep the first and last character, star the rest. Short secrets are
    fully starred so masking never gives most of a password away."""
    if len(secret) <= 4:
        return "*" * len(secret)
    return secret[0] + "*" * (len(secret) - 2) + secret[-1]


@dataclass
class _Pending:
    username: str
    timestamp: float


class CredentialExtractor:
    """Stateful: FTP/POP3 send USER and PASS in separate packets, so the
    username is remembered per (client, client port, server, server port)
    until the PASS arrives. The pending table is bounded."""

    MAX_PENDING = 10_000

    def __init__(self, reveal: bool = False) -> None:
        self.reveal = reveal
        self._pending: dict[tuple[str, int, str, int], _Pending] = {}

    def _record(
        self, protocol: str, kind: str, src: str, sport: int, dst: str, dport: int, ts: float, username: str | None, secret: str
    ) -> CredentialRecord:
        return CredentialRecord(
            protocol=protocol,
            kind=kind,
            src_ip=src,
            src_port=sport,
            dst_ip=dst,
            dst_port=dport,
            timestamp=ts,
            username=username,
            secret=secret if self.reveal else mask_secret(secret),
            secret_length=len(secret),
            masked=not self.reveal,
        )

    def extract(self, payload: bytes, src: str, sport: int, dst: str, dport: int, ts: float) -> list[CredentialRecord]:
        if not payload:
            return []
        out: list[CredentialRecord] = []
        try:
            if dport in USER_PASS_PORTS:
                out.extend(self._user_pass(payload, src, sport, dst, dport, ts))
            if dport in IMAP_PORTS:
                out.extend(self._imap_login(payload, src, sport, dst, dport, ts))
            if dport in SMTP_PORTS | IMAP_PORTS | POP3_PORTS:
                out.extend(self._auth_plain(payload, src, sport, dst, dport, ts))
            if payload[:8].upper().startswith((b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"HEAD ", b"OPTIONS ")):
                out.extend(self._http(payload, src, sport, dst, dport, ts))
        except Exception:  # noqa: BLE001 - one odd payload must never stop the analysis
            return out
        return out

    # -- FTP / POP3 -----------------------------------------------------
    def _user_pass(self, payload: bytes, src: str, sport: int, dst: str, dport: int, ts: float) -> list[CredentialRecord]:
        protocol = "FTP" if dport in FTP_PORTS else "POP3"
        out = []
        key = (src, sport, dst, dport)
        for raw in payload.split(b"\r\n"):
            line = raw.decode("latin-1").strip()
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "USER" and arg:
                if key not in self._pending and len(self._pending) >= self.MAX_PENDING:
                    self._pending.pop(next(iter(self._pending)))
                self._pending[key] = _Pending(arg, ts)
            elif cmd == "PASS":
                pending = self._pending.pop(key, None)
                username = pending.username if pending else None
                # Anonymous FTP sends an e-mail address as the "password".
                kind = "anonymous login" if username and username.lower() in ("anonymous", "ftp") else "USER/PASS"
                out.append(self._record(protocol, kind, src, sport, dst, dport, ts, username, arg))
        return out

    # -- IMAP -------------------------------------------------------------
    def _imap_login(self, payload: bytes, src: str, sport: int, dst: str, dport: int, ts: float) -> list[CredentialRecord]:
        out = []
        for raw in payload.split(b"\r\n"):
            m = _IMAP_LOGIN_RE.match(raw.decode("latin-1"))
            if m:
                out.append(self._record("IMAP", "LOGIN", src, sport, dst, dport, ts, m.group(2), m.group(4)))
        return out

    # -- AUTH PLAIN (SMTP / IMAP / POP3) -------------------------------------
    def _auth_plain(self, payload: bytes, src: str, sport: int, dst: str, dport: int, ts: float) -> list[CredentialRecord]:
        protocol = "SMTP" if dport in SMTP_PORTS else "IMAP" if dport in IMAP_PORTS else "POP3"
        out = []
        for raw in payload.split(b"\r\n"):
            m = _AUTH_PLAIN_RE.match(raw.decode("latin-1"))
            if not m:
                continue
            try:
                decoded = base64.b64decode(m.group(1), validate=True).decode("utf-8", errors="replace")
            except (binascii.Error, ValueError):
                continue
            parts = decoded.split("\x00")
            if len(parts) == 3 and parts[2]:
                out.append(self._record(protocol, "AUTH PLAIN", src, sport, dst, dport, ts, parts[1] or parts[0], parts[2]))
        return out

    # -- HTTP -------------------------------------------------------------
    def _http(self, payload: bytes, src: str, sport: int, dst: str, dport: int, ts: float) -> list[CredentialRecord]:
        out = []
        head, sep, body = payload.partition(b"\r\n\r\n")
        m = _BASIC_RE.search(head)
        if m:
            try:
                decoded = base64.b64decode(m.group(1), validate=True).decode("utf-8", errors="replace")
            except (binascii.Error, ValueError):
                decoded = ""
            user, colon, secret = decoded.partition(":")
            if colon:
                out.append(self._record("HTTP", "Basic auth", src, sport, dst, dport, ts, user, secret))
        if sep and body and b"x-www-form-urlencoded" in head.lower():
            fields = parse_qsl(body.decode("latin-1"), keep_blank_values=True)
            lowered = [(k.lower(), v) for k, v in fields]
            form_secret = next((v for k, v in lowered if k in _PASSWORD_FIELDS and v), None)
            if form_secret is not None:
                form_user = next((v for k, v in lowered if k in _USER_FIELDS and v), None)
                out.append(self._record("HTTP", "form POST", src, sport, dst, dport, ts, form_user, form_secret))
        return out
