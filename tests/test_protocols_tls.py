from __future__ import annotations

from wirescope.protocols.tls import parse_tls_client_hello


def _build_client_hello(sni_host: bytes) -> bytes:
    server_name_entry = bytes([0x00]) + len(sni_host).to_bytes(2, "big") + sni_host
    server_name_list = len(server_name_entry).to_bytes(2, "big") + server_name_entry
    sni_extension = (0x0000).to_bytes(2, "big") + len(server_name_list).to_bytes(2, "big") + server_name_list
    extensions = sni_extension
    body = (
        bytes([0x03, 0x03])  # client version
        + b"\x00" * 32  # random
        + bytes([0x00])  # session id length
        + (0x02).to_bytes(2, "big") + bytes([0x00, 0x2f])  # cipher suites
        + bytes([0x01, 0x00])  # compression methods
        + len(extensions).to_bytes(2, "big")
        + extensions
    )
    handshake = bytes([0x01]) + len(body).to_bytes(3, "big") + body
    return bytes([0x16, 0x03, 0x01]) + len(handshake).to_bytes(2, "big") + handshake


def test_parse_tls_client_hello_extracts_sni():
    payload = _build_client_hello(b"secure.example.net")
    info = parse_tls_client_hello(payload, "1.1.1.1", "2.2.2.2", 1.0)
    assert info is not None
    assert info.sni == "secure.example.net"
    assert info.record_version == "TLS 1.0"


def test_parse_tls_client_hello_different_sni():
    payload = _build_client_hello(b"a.b.c")
    info = parse_tls_client_hello(payload, "1.1.1.1", "2.2.2.2", 1.0)
    assert info.sni == "a.b.c"


def test_parse_tls_rejects_non_handshake_payload():
    assert parse_tls_client_hello(b"not tls at all" * 5, "a", "b", 1.0) is None


def test_parse_tls_rejects_short_payload():
    assert parse_tls_client_hello(b"\x16\x03\x01", "a", "b", 1.0) is None


def test_parse_tls_rejects_non_client_hello_handshake():
    # content type handshake, but handshake type is ServerHello (0x02), not ClientHello.
    payload = bytes([0x16, 0x03, 0x01, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]) + b"\x00" * 40
    assert parse_tls_client_hello(payload, "a", "b", 1.0) is None


def _build_client_hello_with_leading_unknown_extension(sni_host: bytes) -> bytes:
    """Same as _build_client_hello but with an unrecognized extension type
    placed before the SNI extension - the parser must walk past it using
    its declared length rather than assuming SNI is first."""
    unknown_extension = (0x00FF).to_bytes(2, "big") + (0x0004).to_bytes(2, "big") + b"\xde\xad\xbe\xef"

    server_name_entry = bytes([0x00]) + len(sni_host).to_bytes(2, "big") + sni_host
    server_name_list = len(server_name_entry).to_bytes(2, "big") + server_name_entry
    sni_extension = (0x0000).to_bytes(2, "big") + len(server_name_list).to_bytes(2, "big") + server_name_list

    extensions = unknown_extension + sni_extension
    body = (
        bytes([0x03, 0x03])
        + b"\x00" * 32
        + bytes([0x00])
        + (0x02).to_bytes(2, "big") + bytes([0x00, 0x2f])
        + bytes([0x01, 0x00])
        + len(extensions).to_bytes(2, "big")
        + extensions
    )
    handshake = bytes([0x01]) + len(body).to_bytes(3, "big") + body
    return bytes([0x16, 0x03, 0x01]) + len(handshake).to_bytes(2, "big") + handshake


def test_parse_tls_finds_sni_past_an_unknown_leading_extension():
    payload = _build_client_hello_with_leading_unknown_extension(b"secure.example.net")
    info = parse_tls_client_hello(payload, "a", "b", 1.0)
    assert info is not None
    assert info.sni == "secure.example.net"


def test_parse_tls_truncated_at_every_offset_never_raises():
    """A capture with a small snaplen can hand us a ClientHello cut off at
    any byte boundary. None of those truncations should raise - each must
    either parse partial-but-safe data or return None."""
    full_payload = _build_client_hello(b"secure.example.net")
    for cut in range(len(full_payload)):
        result = parse_tls_client_hello(full_payload[:cut], "a", "b", 1.0)
        assert result is None or result.sni is None or isinstance(result.sni, str)


def test_parse_tls_does_not_crash_on_random_garbage_of_various_lengths():
    """Fuzz-lite: random bytes must never raise, even when they happen to
    pass the first two header-byte checks by chance."""
    import os

    for length in (0, 1, 5, 16, 43, 64, 512, 4096):
        garbage = bytearray(os.urandom(length))
        if len(garbage) > 5:
            garbage[0] = 0x16  # force content-type=handshake so more of the
            garbage[5] = 0x01  # parser's internal logic actually gets exercised
        result = parse_tls_client_hello(bytes(garbage), "a", "b", 1.0)
        assert result is None or result.sni is None or isinstance(result.sni, str)


# --- JA3 / ALPN ---------------------------------------------------------

def _ext(ext_type: int, data: bytes) -> bytes:
    return ext_type.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data


def _hello(version: int, ciphers: list[int], extensions: bytes, record_minor: int = 0x01) -> bytes:
    cipher_bytes = b"".join(c.to_bytes(2, "big") for c in ciphers)
    body = (
        version.to_bytes(2, "big")
        + b"\x11" * 32
        + bytes([0x00])
        + len(cipher_bytes).to_bytes(2, "big") + cipher_bytes
        + bytes([0x01, 0x00])
        + len(extensions).to_bytes(2, "big") + extensions
    )
    handshake = bytes([0x01]) + len(body).to_bytes(3, "big") + body
    return bytes([0x16, 0x03, record_minor]) + len(handshake).to_bytes(2, "big") + handshake


def _sni_ext(host: bytes) -> bytes:
    entry = bytes([0x00]) + len(host).to_bytes(2, "big") + host
    return _ext(0x0000, len(entry).to_bytes(2, "big") + entry)


def _groups_ext(groups: list[int]) -> bytes:
    data = b"".join(g.to_bytes(2, "big") for g in groups)
    return _ext(0x000A, len(data).to_bytes(2, "big") + data)


def _points_ext(formats: list[int]) -> bytes:
    return _ext(0x000B, bytes([len(formats)]) + bytes(formats))


def _alpn_ext(protocols: list[bytes]) -> bytes:
    plist = b"".join(bytes([len(p)]) + p for p in protocols)
    return _ext(0x0010, len(plist).to_bytes(2, "big") + plist)


def test_ja3_matches_the_reference_example():
    # The worked example from the JA3 project's documentation:
    # 769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0
    payload = _hello(
        0x0301,
        [47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4],
        _sni_ext(b"example.com") + _groups_ext([23, 24, 25]) + _points_ext([0]),
    )
    info = parse_tls_client_hello(payload, "1.1.1.1", "2.2.2.2", 1.0)
    assert info is not None
    assert info.ja3 == "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0"
    assert info.ja3_hash == "ada70206e40642a3e4461f35503241d5"
    assert info.sni == "example.com"


def test_ja3_ignores_grease_values():
    grease = 0x1A1A
    with_grease = _hello(
        0x0303,
        [grease, 4865, 4866],
        _ext(grease, b"") + _sni_ext(b"a.test") + _groups_ext([0x2A2A, 29, 23]) + _points_ext([0]),
    )
    without = _hello(0x0303, [4865, 4866], _sni_ext(b"a.test") + _groups_ext([29, 23]) + _points_ext([0]))
    a = parse_tls_client_hello(with_grease, "x", "y", 1.0)
    b = parse_tls_client_hello(without, "x", "y", 1.0)
    assert a.ja3 == b.ja3 == "771,4865-4866,0-10-11,29-23,0"
    assert a.ja3_hash == b.ja3_hash


def test_alpn_first_protocol_is_extracted():
    payload = _hello(0x0303, [4865], _sni_ext(b"h2.test") + _alpn_ext([b"h2", b"http/1.1"]))
    info = parse_tls_client_hello(payload, "x", "y", 1.0)
    assert info.alpn == "h2"
    assert info.ja3.split(",")[2] == "0-16"


def test_truncated_client_hello_keeps_sni_but_has_no_ja3():
    payload = _hello(0x0303, [4865, 4866], _sni_ext(b"cut.example") + _alpn_ext([b"h2"]) + _groups_ext([29]))
    truncated = payload[:-6]  # snaplen cut inside the last extension
    info = parse_tls_client_hello(truncated, "x", "y", 1.0)
    assert info is not None
    assert info.sni == "cut.example"
    assert info.ja3 is None and info.ja3_hash is None


def test_is_grease():
    from wirescope.protocols.tls import is_grease

    assert all(is_grease(v) for v in (0x0A0A, 0x1A1A, 0xFAFA))
    assert not any(is_grease(v) for v in (0x0A0B, 0x1301, 0x0000, 23))


# --- ServerHello / JA3S -------------------------------------------------

def _server_hello(version: int, cipher: int, extensions: bytes) -> bytes:
    body = (
        version.to_bytes(2, "big")
        + b"\x22" * 32
        + bytes([0x00])
        + cipher.to_bytes(2, "big")
        + bytes([0x00])
        + len(extensions).to_bytes(2, "big") + extensions
    )
    handshake = bytes([0x02]) + len(body).to_bytes(3, "big") + body
    return bytes([0x16, 0x03, 0x03]) + len(handshake).to_bytes(2, "big") + handshake


def test_server_hello_tls13_negotiated_version_and_ja3s():
    import hashlib

    from wirescope.protocols.tls import parse_tls_server_hello

    exts = _ext(0x002B, (0x0304).to_bytes(2, "big")) + _ext(0x0033, b"\x00" * 36)
    info = parse_tls_server_hello(_server_hello(0x0303, 4865, exts))
    assert info is not None
    assert info.negotiated_version == "TLS 1.3"
    assert info.ja3s == "771,4865,43-51"
    assert info.ja3s_hash == hashlib.md5(b"771,4865,43-51").hexdigest()


def test_server_hello_tls12_without_supported_versions():
    from wirescope.protocols.tls import parse_tls_server_hello

    info = parse_tls_server_hello(_server_hello(0x0303, 49199, _ext(0xFF01, b"\x00")))
    assert info.negotiated_version == "TLS 1.2"
    assert info.ja3s == "771,49199,65281"


def test_server_hello_parser_rejects_client_hello():
    from wirescope.protocols.tls import parse_tls_server_hello

    assert parse_tls_server_hello(_hello(0x0303, [4865], _sni_ext(b"x.test"))) is None


def test_looks_like_tls_record():
    from wirescope.protocols.tls import looks_like_tls_record

    assert looks_like_tls_record(b"\x16\x03\x01\x00\x10")
    assert looks_like_tls_record(b"\x17\x03\x03\x00\x10")
    assert not looks_like_tls_record(b"GET / HTTP/1.1")
    assert not looks_like_tls_record(b"\x16\x03\x09\x00\x10")
    assert not looks_like_tls_record(b"\x16\x03")
