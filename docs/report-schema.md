# WireScope JSON export schema

Documents the structure written by `wirescope capture.pcap --json report.json`
(see `wirescope.exporters.json_exporter.to_json_dict`). Same data model the
CSV and HTML exporters are built from, so this doubles as a field reference
for all three export formats.

## Versioning

Every export includes `"schema_version"` (currently `"0.2.0"`, tracked in
`wirescope.exporters.json_exporter.SCHEMA_VERSION`). This is independent of
the package version: WireScope 1.0.0 emits schema `0.1.0`, WireScope 1.1.0
emits `0.2.0`. `0.2.0` only adds fields (`tls[].src_port`,
`tls[].dst_port`, `tls[].alpn`, `tls[].ja3`, `tls[].ja3_hash`,
`tls[].negotiated_version`, `tls[].ja3s`, `tls[].ja3s_hash`,
`findings[].mitre_attack`, the top-level `credentials` and `host_triage`
arrays, `collection_limits.connection_starts_truncated` and
`collection_limits.credentials_truncated`); every `0.1.0` field
keeps its name and type. One documented meaning changed: in
`conversations[]`, `src`/`dst` are now the direction seen first (see
below) instead of an address-ordered choice. Within a `0.x` schema
version, fields may be added but existing fields will not be renamed or
removed without a version bump. There is no automated migration between
versions yet - consumers should check `schema_version` and fail closed on
an unrecognized one rather than guess.

## Top-level keys

| Key | Type | Description |
|---|---|---|
| `schema_version` | string | See above. |
| `capture` | object | Capture-level metadata and totals. |
| `statistics` | object | ICMP/TCP-flag counters, entropy signal, collection-limit flags. |
| `hosts` | array | Per-IP activity, sorted by packet count descending. |
| `ports` | object | `{"source": [...], "destination": [...]}` PortStats arrays. |
| `conversations` | array | Normalized 5-tuple flows, sorted by byte count descending. |
| `dns` | array | DNS queries and responses, as separate entries. |
| `http` | array | Plaintext HTTP requests and responses, as separate entries. |
| `tls` | array | TLS handshake metadata (SNI, ALPN, JA3, JA3S, versions). |
| `credentials` | array | Cleartext usernames/secrets (masked by default). |
| `host_triage` | array | Hosts ranked by their findings - where to look first. |
| `arp` | array | Per-IP ARP activity. |
| `findings` | array | Heuristic + IOC findings, most severe first. |

## `capture`

`file_name`, `file_size_bytes`, `capture_start`/`capture_end` (Unix
timestamps, `null` if the filtered capture matched zero packets),
`duration_seconds`, `total_packets`/`total_bytes` (post-filter),
`average_packet_size`, `packets_per_second`/`bytes_per_second` (fall back
to the raw total rather than dividing by zero when duration is 0),
`protocol_counts` (`{ipv4, ipv6, tcp, udp, icmp, arp, other}` - network-
and transport-layer buckets are not mutually exclusive, a packet can
count toward both).

## `statistics`

`icmp` (`{echo_request, echo_reply, type_code_counts}`), `tcp_flags`
(`{syn, ack, fin, rst, psh, syn_only}` - `syn_only` means SYN set, ACK
not set), `high_entropy_packet_count` (weak signal, see Detection
Philosophy in the README), `collection_limits` (per-category
`*_truncated` booleans - `true` means that collection hit its cap and
further detail records were not retained; totals elsewhere stay
accurate), `malformed_packet_count` (packets that raised during parsing
and were skipped rather than aborting the run - nonzero doesn't
necessarily mean malicious, could be an unusual encapsulation or a bug).

## `hosts[]`

`ip`, `packet_count`, `bytes_sent`, `bytes_received`, `total_bytes`,
`unique_peers` (a count, not the peer list), `ports_used` (sorted list,
source or destination).

## `ports.source[]` / `ports.destination[]`

`port`, `protocol` (`TCP`/`UDP`), `packet_count`, `service_name` (from a
small hardcoded well-known-ports map, `null` if unrecognized - a hint,
not a fact).

## `conversations[]`

`src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `packet_count`,
`byte_count`, `first_seen`, `last_seen`, `duration_seconds`. `src`/`dst`
follow the direction of the first packet seen for the flow, which is
normally the side that opened it (the SYN sender for TCP). If the capture
starts mid-flow, the first packet may be a reply, so treat it as a strong
hint rather than proof of who initiated. Reverse-direction packets are
folded into the same entry.

## `dns[]`

`query_name`, `query_type` (`A`/`AAAA`/`CNAME`/`MX`/`TXT` or the raw
numeric type as a string), `source`, `destination`, `timestamp`,
`is_response`, `response_code` (`null` for queries), `answers` (decoded
rdata strings, empty for queries/NXDOMAIN). Queries and responses are not
linked by an id - match via `query_name`/timestamp proximity if needed.

## `http[]`

`direction` (`request`/`response`), `src_ip`, `dst_ip`, `timestamp`, then
request-only (`method`, `host`, `path`, `user_agent`) and response-only
(`status_code`, `content_type`, `server`) fields - whichever side doesn't
apply is `null`. Plaintext only; TLS is never decrypted.

## `tls[]`

One entry per ClientHello. `src_ip`, `src_port`, `dst_ip`, `dst_port`
(the client is `src`), `timestamp`, `sni` (`null` if absent/unparseable),
`record_version` (record-layer version string - TLS 1.3 still negotiates
over a record layer claiming 1.2, so this cannot distinguish 1.2 from
1.3), `alpn` (first ALPN protocol offered, e.g. `"h2"`, or `null`),
`ja3` (the JA3 string: `version,ciphers,extensions,groups,point_formats`,
GREASE values removed) and `ja3_hash` (its MD5). `ja3`/`ja3_hash` are
`null` when the ClientHello was truncated in the capture, because a
partial fingerprint would be wrong.

When the matching ServerHello (same client and server IP and port) is in
the capture: `negotiated_version` (e.g. `"TLS 1.3"`, taken from the
`supported_versions` extension when present, else the ServerHello
version), `ja3s` (`version,cipher,extensions`) and `ja3s_hash` (its MD5).
All three are `null` without a ServerHello. TLS is recognised by its
record header on any TCP port. No certificate data and no JA4 - see
README Roadmap.

## `arp[]`

`ip`, `mac_addresses` (sorted list - more than one is the raw fact the
"Possible ARP inconsistency" finding is built from, not a conclusion on
its own), `requests`, `replies`.

## `findings[]`

`title`, `severity` (`INFO`/`LOW`/`MEDIUM`/`HIGH`), `description`,
`evidence` (a short, specific observed fact), `confidence`
(`low`/`medium`/`high`, free-text, not calibrated against ground truth),
`host` (nullable), `timestamp` (nullable), `mitre_attack` (list of
MITRE ATT&CK technique IDs such as `"T1046"` or `"T1071.004"` the finding
may relate to; empty for findings with no mapping, such as IOC matches).
Every finding is a hypothesis for an analyst to review, not a verdict.

## `credentials[]`

`protocol` (`HTTP`/`FTP`/`POP3`/`IMAP`/`SMTP`), `kind` (`Basic auth`,
`form POST`, `USER/PASS`, `anonymous login`, `LOGIN`, `AUTH PLAIN`),
`src_ip`, `src_port`, `dst_ip`, `dst_port` (the client is `src`),
`timestamp`, `username` (`null` when the USER command was not captured),
`secret`, `secret_length` (the real length), `masked` (`true` unless the
run used `--reveal-credentials`). A masked secret keeps its first and last
character and stars the rest; secrets of 4 characters or fewer are fully
starred. A report made with `--reveal-credentials` contains real
passwords - handle it accordingly.

## `host_triage[]`

`ip`, `score` (sum over the host's findings: HIGH 10, MEDIUM 5, LOW 2,
INFO 0.5), `finding_count`, `top_severity`, `titles` (distinct finding
titles, most severe first), `mitre_attack` (distinct technique IDs from
those findings). Sorted by score, then top severity. Findings with no
`host` don't count towards any host. A ranking of where to look first,
not a verdict on any host.
