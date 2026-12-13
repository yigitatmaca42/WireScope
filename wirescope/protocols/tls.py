"""Minimal TLS ClientHello parsing - SNI, ALPN and JA3 fingerprinting.

WireScope never attempts to decrypt TLS and does not parse certificates
(X.509 parsing correctly is its own substantial project; a half-reliable
implementation would be worse than none, per the "don't overclaim" rule).
This module reads just enough of the record + handshake to pull out:

- the Server Name Indication (SNI) extension,
- the first ALPN protocol offered (e.g. ``h2``, ``http/1.1``),
- a JA3 client fingerprint (Salesforce's JA3 method: TLS version, cipher
  suites, extensions, supported groups and EC point formats, GREASE values
  removed, MD5-hashed),
- and from the ServerHello, a JA3S server fingerprint (version, chosen
  cipher, extensions) plus the version actually negotiated (the
  supported_versions extension is the only place TLS 1.3 shows up).

Everything is parsed by hand - no external TLS library dependency.

JA3 is only produced when the whole ClientHello up to the end of the
extensions block is present in the payload. A truncated capture (small
snaplen) or a ClientHello split across TCP segments would otherwise yield
a wrong fingerprint, and a wrong fingerprint is worse than none.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from wirescope.models import TlsInfo

_RECORD_VERSIONS = {
    (3, 1): "TLS 1.0",
    (3, 2): "TLS 1.1",
    (3, 3): "TLS 1.2 / TLS 1.3 (record layer)",
}

_HANDSHAKE_CLIENT_HELLO = 0x01
_HANDSHAKE_SERVER_HELLO = 0x02
_CONTENT_TYPE_HANDSHAKE = 0x16
_EXTENSION_SNI = 0x0000
_EXTENSION_SUPPORTED_GROUPS = 0x000A
_EXTENSION_EC_POINT_FORMATS = 0x000B
_EXTENSION_ALPN = 0x0010
_EXTENSION_SUPPORTED_VERSIONS = 0x002B

_VERSION_NAMES = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}


def looks_like_tls_record(payload: bytes) -> bool:
    """True if the payload starts like a TLS record header: content type
    20-23 (change_cipher_spec, alert, handshake, application_data) and a
    3.x version. Used to find TLS on non-standard ports."""
    return len(payload) >= 5 and 20 <= payload[0] <= 23 and payload[1] == 3 and payload[2] <= 4


def is_grease(value: int) -> bool:
    """GREASE values (RFC 8701) look like 0x?A?A with both bytes equal.
    Clients insert them randomly, so JA3 ignores them."""
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


def _u16_list(data: bytes) -> list[int]:
    return [int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data) - 1, 2)]


def _parse_extensions(extensions: bytes) -> list[tuple[int, bytes]]:
    """Split the extensions block into (type, data) pairs. Stops at the first
    entry that would run past the end of the block."""
    out: list[tuple[int, bytes]] = []
    offset = 0
    while offset + 4 <= len(extensions):
        ext_type = int.from_bytes(extensions[offset : offset + 2], "big")
        ext_len = int.from_bytes(extensions[offset + 2 : offset + 4], "big")
        if offset + 4 + ext_len > len(extensions):
            break
        out.append((ext_type, extensions[offset + 4 : offset + 4 + ext_len]))
        offset += 4 + ext_len
    return out


def _extract_sni(ext_data: bytes) -> str | None:
    if len(ext_data) < 2:
        return None
    list_len = int.from_bytes(ext_data[0:2], "big")
    server_name_list = ext_data[2 : 2 + list_len]
    pos = 0
    while pos + 3 <= len(server_name_list):
        name_type = server_name_list[pos]
        name_len = int.from_bytes(server_name_list[pos + 1 : pos + 3], "big")
        name = server_name_list[pos + 3 : pos + 3 + name_len]
        if name_type == 0:  # host_name
            try:
                return name.decode("ascii")
            except UnicodeDecodeError:
                return name.decode("latin-1", errors="replace")
        pos += 3 + name_len
    return None


def _extract_alpn(ext_data: bytes) -> str | None:
    """First protocol in the ALPN list, as offered by the client."""
    if len(ext_data) < 3:
        return None
    first_len = ext_data[2]
    proto = ext_data[3 : 3 + first_len]
    if len(proto) != first_len or not proto:
        return None
    return proto.decode("ascii", errors="replace")


def _groups(ext_data: bytes) -> list[int]:
    if len(ext_data) < 2:
        return []
    list_len = int.from_bytes(ext_data[0:2], "big")
    return [g for g in _u16_list(ext_data[2 : 2 + list_len]) if not is_grease(g)]


def _point_formats(ext_data: bytes) -> list[int]:
    if not ext_data:
        return []
    list_len = ext_data[0]
    return list(ext_data[1 : 1 + list_len])


def ja3_string(
    client_version: int,
    ciphers: list[int],
    extension_types: list[int],
    groups: list[int],
    point_formats: list[int],
) -> str:
    def join(values: list[int]) -> str:
        return "-".join(str(v) for v in values)

    return ",".join(
        [
            str(client_version),
            join([c for c in ciphers if not is_grease(c)]),
            join([e for e in extension_types if not is_grease(e)]),
            join(groups),
            join(point_formats),
        ]
    )


def ja3s_string(server_version: int, cipher: int, extension_types: list[int]) -> str:
    return ",".join(
        [
            str(server_version),
            str(cipher),
            "-".join(str(e) for e in extension_types if not is_grease(e)),
        ]
    )


@dataclass
class ServerHelloInfo:
    """What WireScope takes from a ServerHello."""

    cipher: int
    negotiated_version: str
    ja3s: str | None
    ja3s_hash: str | None


def parse_tls_server_hello(payload: bytes) -> ServerHelloInfo | None:
    """Parse a TCP payload starting with a TLS record that carries a
    ServerHello. Returns None for anything else."""
    if len(payload) < 43 or payload[0] != _CONTENT_TYPE_HANDSHAKE or payload[5] != _HANDSHAKE_SERVER_HELLO:
        return None
    pos = 5 + 4
    server_version = int.from_bytes(payload[pos : pos + 2], "big")
    pos += 2 + 32
    if pos >= len(payload):
        return None
    session_id_len = payload[pos]
    pos += 1 + session_id_len
    if pos + 3 > len(payload):
        return None
    cipher = int.from_bytes(payload[pos : pos + 2], "big")
    pos += 2 + 1  # cipher + compression method
    ext_types: list[int] = []
    negotiated = server_version
    complete = True
    if pos + 2 <= len(payload):
        ext_total = int.from_bytes(payload[pos : pos + 2], "big")
        extensions = payload[pos + 2 : pos + 2 + ext_total]
        complete = len(extensions) == ext_total
        for ext_type, ext_data in _parse_extensions(extensions):
            ext_types.append(ext_type)
            if ext_type == _EXTENSION_SUPPORTED_VERSIONS and len(ext_data) == 2:
                negotiated = int.from_bytes(ext_data, "big")
    ja3s = ja3s_hash = None
    if complete:
        ja3s = ja3s_string(server_version, cipher, ext_types)
        ja3s_hash = hashlib.md5(ja3s.encode("ascii"), usedforsecurity=False).hexdigest()
    return ServerHelloInfo(
        cipher=cipher,
        negotiated_version=_VERSION_NAMES.get(negotiated, f"unknown (0x{negotiated:04x})"),
        ja3s=ja3s,
        ja3s_hash=ja3s_hash,
    )


def parse_tls_client_hello(
    payload: bytes, src_ip: str, dst_ip: str, timestamp: float
) -> TlsInfo | None:
    """Parse a TCP payload that is expected to start with a TLS record
    containing a ClientHello. Returns None for anything that doesn't match,
    rather than guessing."""
    if len(payload) < 43 or payload[0] != _CONTENT_TYPE_HANDSHAKE:
        return None

    record_major, record_minor = payload[1], payload[2]
    # Truncated captures (small snaplen) are common; we don't validate the
    # declared record length against the actual payload length and just
    # parse whatever bytes are present. JA3 is only emitted when the parse
    # below reaches the end of the extensions block.
    if payload[5] != _HANDSHAKE_CLIENT_HELLO:
        return None

    pos = 5  # after the 5-byte record header (type + version + length)
    pos += 4  # handshake header: 1 type byte + 3 length bytes
    client_version = int.from_bytes(payload[pos : pos + 2], "big")
    pos += 2  # client version
    pos += 32  # random
    if pos >= len(payload):
        return None

    session_id_len = payload[pos]
    pos += 1 + session_id_len
    if pos + 2 > len(payload):
        return None

    cipher_suites_len = int.from_bytes(payload[pos : pos + 2], "big")
    cipher_bytes = payload[pos + 2 : pos + 2 + cipher_suites_len]
    complete = len(cipher_bytes) == cipher_suites_len
    pos += 2 + cipher_suites_len
    if pos + 1 > len(payload):
        return None

    compression_len = payload[pos]
    pos += 1 + compression_len
    if pos + 2 > len(payload):
        return None

    extensions_total_len = int.from_bytes(payload[pos : pos + 2], "big")
    pos += 2
    extensions = payload[pos : pos + extensions_total_len]
    complete = complete and len(extensions) == extensions_total_len

    parsed = _parse_extensions(extensions) if extensions else []

    sni = alpn = None
    groups: list[int] = []
    point_formats: list[int] = []
    for ext_type, ext_data in parsed:
        if ext_type == _EXTENSION_SNI and sni is None:
            sni = _extract_sni(ext_data)
        elif ext_type == _EXTENSION_ALPN and alpn is None:
            alpn = _extract_alpn(ext_data)
        elif ext_type == _EXTENSION_SUPPORTED_GROUPS:
            groups = _groups(ext_data)
        elif ext_type == _EXTENSION_EC_POINT_FORMATS:
            point_formats = _point_formats(ext_data)

    ja3 = ja3_hash = None
    if complete:
        ja3 = ja3_string(
            client_version,
            _u16_list(cipher_bytes),
            [ext_type for ext_type, _ in parsed],
            groups,
            point_formats,
        )
        ja3_hash = hashlib.md5(ja3.encode("ascii"), usedforsecurity=False).hexdigest()

    return TlsInfo(
        src_ip=src_ip,
        dst_ip=dst_ip,
        timestamp=timestamp,
        sni=sni,
        record_version=_RECORD_VERSIONS.get((record_major, record_minor), "unknown"),
        alpn=alpn,
        ja3=ja3,
        ja3_hash=ja3_hash,
    )
