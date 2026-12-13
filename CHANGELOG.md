# Changelog

All notable changes to this project are documented in this file.

This project follows [Semantic Versioning](https://semver.org/): PATCH for
backward-compatible bug/parser/security fixes, MINOR for new
backward-compatible features, MAJOR for breaking CLI or report-schema
changes. The JSON/report schema carries its own `schema_version`, separate
from the package version.

## [1.1.0] - 2026-12-13

New, backward-compatible analysis features. The JSON/report
`schema_version` moves to `0.2.0`, which only adds fields.

### Added

- TLS: **JA3 client fingerprint** (`ja3` string and `ja3_hash` MD5) from the
  ClientHello, following the original JA3 method (TLS version, cipher
  suites, extensions, supported groups, EC point formats; GREASE values per
  RFC 8701 removed). Only emitted when the full ClientHello is present in
  the payload - a truncated one gets `null` rather than a wrong fingerprint.
- TLS: first offered **ALPN** protocol (`alpn`, e.g. `h2`).
- TLS: the **ServerHello** is now parsed and paired with its ClientHello,
  adding the **negotiated version** (TLS 1.3 read from `supported_versions`)
  and a **JA3S server fingerprint** (`ja3s`, `ja3s_hash`). TLS records also
  carry `src_port`/`dst_port`.
- TLS is recognised by its record header on **any TCP port**, not only 443,
  so TLS on 8443, 9443 or 53/tcp is parsed too, and TLS payloads are no
  longer reported as "high-entropy" traffic.
- JA3/JA3S/ALPN/version shown in the terminal TLS table, the HTML report
  (hover a hash for the full string) and a new `tls.csv` export.
- IOC files accept **JA3/JA3S hashes** (a 32-character hex line, optionally
  prefixed `ja3:` or `ja3s:`), raising "IOC match: known JA3 / JA3S
  fingerprint observed" findings.
- Heuristic: **Possible beaconing** - one host opening TCP connections to
  the same destination and port at a near-constant interval (at least 6
  connections, mean interval >= 5 s, jitter <= 15%). Sub-second SYN
  retransmissions are ignored.
- Heuristic: **Possible DNS tunneling** - 25+ unique subdomains under one
  parent domain that are long (20+ characters on average) or random-looking
  (3.5+ bits/char), with the share of TXT/NULL queries and the main
  querying host in the evidence.
- Heuristic: **Possible DGA** - 15+ distinct NXDOMAIN names for one host;
  MEDIUM when the names look random, LOW otherwise.
- Heuristic: **Web attack pattern in HTTP request** - path traversal, SQL
  injection, cross-site scripting, command injection / web shell access
  and Log4Shell-style JNDI lookups in the URL (decoded twice) or the
  User-Agent, grouped per source, destination and category.
- Heuristic: **User-Agent** of well-known scanners and attack tools
  (sqlmap, Nikto, Nmap, gobuster, ffuf, Hydra, ...) at MEDIUM, and of
  scripted clients (curl, wget, python-requests, Go, PowerShell, ...) at
  INFO.
- **Cleartext credential extraction**: HTTP Basic auth and HTML-form POSTs,
  FTP and POP3 `USER`/`PASS` (paired per connection), IMAP `LOGIN` and
  `AUTH PLAIN` (SMTP/IMAP/POP3). Shown with `--credentials`, in a new
  `credentials` JSON array, `credentials.csv` and an HTML section, and
  raised as "Cleartext credentials observed (<protocol>)" findings (HIGH;
  LOW when only anonymous FTP logins were seen). Secrets are masked by
  default (first and last character kept); `--reveal-credentials` keeps
  them in full.
- Heuristic: **Executable or script downloaded over HTTP** - a request for
  a program/script file (`.exe`, `.ps1`, `.sh`, `.hta`, `.jar`, ...) or a
  response with an executable Content-Type.
- **MITRE ATT&CK pointers**: every heuristic finding carries the technique
  IDs it may relate to (`findings[].mitre_attack`), shown under the title
  in the terminal and as links to attack.mitre.org in the HTML report.
- **Hosts to review first**: hosts ranked by the severity of their findings,
  shown after the findings in the terminal, near the top of the HTML report
  (with a findings-by-severity strip), and as `host_triage` in JSON and
  `host_triage.csv`.
- HTTP is recognised by its request/response line on any TCP port, not only
  80/8080/8000.
- Analyzer: TCP connection-start times per (source, destination, port),
  bounded by `CollectionLimits.max_connection_series` /
  `max_starts_per_series` and flagged with `connection_starts_truncated`.
- README screenshots of the HTML report and terminal output
  (`docs/images/`), and bilingual (English/Turkish) release notes in
  `docs/release-notes-1.1.0.md`.
- `examples/sample_iocs.txt`, and a sample capture that now also contains
  a JA3-able ClientHello with its ServerHello, DNS TXT queries with
  hex-encoded subdomains, a 30-second beacon, DGA-style lookups and
  sqlmap-style requests, an FTP and an HTTP form login, and a web server
  fetching a shell script, so every heuristic can be tried out.
- New tests (173 total), including the JA3 reference example from the JA3
  project, regression tests for every fix below, and false-positive
  checks for the web attack patterns.

### Changed

- IOC domain matches are grouped per (querying host, IOC entry) and count
  only queries, not responses: 300 lookups under one bad domain now give
  one finding with the number of names and queries, instead of one per
  name.
- Findings are sorted by severity after IOC matching too, so HIGH IOC
  matches come first instead of being appended at the bottom.
- Conversations: `src`/`dst` now follow the direction seen first (normally
  the initiator) rather than the address order. The JSON field names are
  unchanged.
- TLS extension parsing now stops at an extension that runs past the end
  of the extensions block instead of reading a partial one.

### Fixed

- A port scan was missed when the scanner's IP address sorted after its
  target's: conversations were stored with source and destination swapped,
  so the "many distinct destination ports" heuristic counted the target's
  ports instead of the scanner's.
- "Traffic to an uncommon port" no longer reports a client's ephemeral
  port just because the server's replies were sent to it.

## [1.0.0] - 2026-10-01

First public, stable release. It contains the initial feature set (see
[0.1.0] below, which was never published) plus the hardening pass listed
here. No new analysis features were added between 0.1.0 and 1.0.0; the
JSON/report `schema_version` remains `0.1.0`.

### Fixed

- Analyzer: a single malformed/unexpected packet no longer aborts analysis
  of the rest of the capture - per-packet processing is now isolated in a
  try/except, with skipped packets counted in `malformed_packet_count`
  (surfaced in the terminal header, JSON, and HTML report).
- CSV export: values starting with `=`, `+`, `-`, or `@` are now
  neutralized against spreadsheet "formula injection" before being
  written (capture-derived strings are untrusted input).
- `CollectionLimits` now also bounds `hosts`, `ports_src`/`ports_dst`, and
  `arp_entries` (previously only DNS/HTTP/TLS/conversations were capped),
  closing a memory-growth gap on captures with many unique IPs/ports.
- IOC domain matching is now suffix-based (`example.com` also matches
  `sub.example.com`) instead of exact-match only, and is documented as
  such; malformed IOC file lines are now reported as a warning instead of
  being silently treated as unmatchable domains.
- CLI: unexpected internal errors (anything not already a `WireScopeError`)
  now get the same clean-error treatment as known errors, with a distinct
  exit code (2) from "bad input" errors (1); Ctrl+C now prints a clean
  "Analysis interrupted." instead of a raw `KeyboardInterrupt` traceback
  (exit 130).
- HTML report: tables now scroll horizontally on narrow viewports instead
  of overflowing; added a small-viewport media query and a minimal print
  stylesheet.
- Local default branch renamed `master` -> `main` to match the CI
  workflow's trigger and modern convention (no history rewritten).

### Added

- Dedicated flow-normalization tests (A<->B folding across IPv4/IPv6/
  TCP/UDP, non-folding of distinct 5-tuples, order-independence).
- A regression test proving a malformed DNS packet is skipped rather than
  crashing the run, with the rest of the capture still processed.
- A regression test proving the HTML report HTML-escapes every
  capture-derived field (DNS query name, HTTP host/path/user-agent, TLS
  SNI, finding text) - this was already correct, now pinned down.
- Malformed/fuzz-lite input tests for the HTTP and TLS parsers (random
  bytes, truncation at every byte offset of a valid TLS ClientHello,
  case-insensitive Host header, unknown TLS extensions before SNI).
- `docs/report-schema.md`: field-by-field documentation of the JSON
  export schema (also covers CSV/HTML, which share the same model).

## [0.1.0] - 2026-09-28

Initial internal build (never published; superseded by 1.0.0).

### Added

- Streaming PCAP/PCAPNG/CAP analysis engine built on Scapy's `PcapReader`.
- Capture summary (packet/byte totals, duration, rates, protocol mix).
- Host analysis (packets, bytes sent/received, unique peers, ports used).
- Port analysis (top source/destination ports with well-known-service
  labels for a small hardcoded set of ports).
- Conversation/flow tracking with normalized 5-tuple direction.
- DNS parsing: queries, responses, A/AAAA/CNAME/MX/TXT records, NXDOMAIN
  tracking, unique-domain counting.
- Plaintext HTTP request/response parsing (method, host, path, user-agent,
  status code, content-type, server).
- TLS ClientHello SNI extraction (record-layer version only; no
  certificate parsing, no decryption).
- ARP request/reply tracking with IP↔MAC mapping.
- ICMP type/code statistics.
- TCP flag statistics (SYN/ACK/FIN/RST/PSH).
- Hedged heuristic findings (INFO/LOW/MEDIUM/HIGH): plaintext HTTP/FTP/
  Telnet, uncommon ports, high SYN-to-ACK ratio, one host contacting many
  ports/peers, DNS query bursts, unusually long DNS labels, large
  transfers, ARP inconsistencies, high-entropy payloads.
- Simple IOC matching against a flat text file of IPs/domains.
- CLI filters: `--ip`, `--port`, `--protocol` (combinable, applied
  consistently across the whole analysis).
- Rich-based terminal output: summary, hosts, ports, DNS, HTTP, TLS,
  conversations, findings.
- JSON export with a stable schema.
- CSV export (one file per category).
- Standalone offline HTML report with inline SVG visualizations
  (protocol distribution, top hosts, packets-over-time timeline).
- `examples/generate_sample_pcap.py` for generating a synthetic capture
  without needing a real one.
- Test suite (pytest) covering models, protocol parsers, the analyzer,
  heuristics, IOC matching, exporters, and the CLI.
- GitHub Actions CI (Python 3.11/3.12/3.13: install, lint, test).

### Known limitations (see README Roadmap)

- No IOC hash/URL matching yet, only IP/domain.
- No PyShark/tshark backend - Scapy only.
- No X.509 certificate parsing or JA3/JA4 fingerprinting.
- No HTTP file/object extraction.
- No TUI/GUI.
