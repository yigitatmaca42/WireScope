# WireScope

**Lightweight PCAP Analysis & Network Forensics Toolkit**

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![CI](https://github.com/yigitatmaca42/WireScope/actions/workflows/ci.yml/badge.svg)

WireScope reads `.pcap` / `.pcapng` / `.cap` captures and pulls out the
things a network forensics triage actually needs first: who talked to whom,
what DNS/HTTP/TLS activity happened, which flows look worth a second look,
and a clean JSON/CSV/HTML report you can hand off or archive. It streams
packets instead of loading a capture into memory, so a multi-gigabyte pcap
doesn't require a multi-gigabyte machine.

It's built for network analysts doing quick triage, forensics/CTF players
picking apart a capture, and anyone who wants a real (if intentionally
scoped) starting point for PCAP tooling rather than a 200-line script.

## Features

- **Streaming engine** - Scapy's `PcapReader` iterates the capture packet by
  packet; nothing is loaded wholesale into memory.
- **Capture summary** - packet/byte totals, duration, rates, protocol mix.
- **Host & port analysis** - top talkers with bytes/peers/ports, top source
  and destination ports with a small well-known-service lookup.
- **Conversations/flows** - normalized 5-tuple flows (A→B and B→A folded
  into one), with packet/byte counts and timing. Source and destination
  are the direction seen first, normally the side that opened the
  connection.
- **DNS** - queries and responses, A/AAAA/CNAME/MX/TXT, NXDOMAIN tracking,
  unique-domain and burst detection.
- **Plaintext HTTP** - method/host/path/user-agent on requests,
  status/content-type/server on responses, recognised on any TCP port
  (a dev server on 5000 or a `python -m http.server` on 8000 included).
  TLS is never decrypted.
- **Cleartext credentials** - usernames and passwords from HTTP Basic
  auth and HTML-form POSTs, FTP and POP3 `USER`/`PASS`, IMAP `LOGIN` and
  `AUTH PLAIN` (SMTP/IMAP/POP3). Secrets are **masked by default** (first
  and last character kept) in every output; `--reveal-credentials` keeps
  them in full for CTF work.
- **TLS metadata** - SNI, the first offered ALPN protocol, and a **JA3
  client fingerprint** (TLS version, cipher suites, extensions, supported
  groups, EC point formats; GREASE values removed; MD5-hashed) from the
  ClientHello. From the matching ServerHello: the **negotiated version**
  (TLS 1.3 is read from the `supported_versions` extension, not the
  record header) and a **JA3S server fingerprint**. TLS is recognised by
  its record header on any TCP port, not just 443. All hand-parsed, no
  extra dependency. JA3/JA3S are only emitted when the full hello is
  present, never from a truncated one. No certificate parsing, no
  decryption.
- **ARP / ICMP / TCP flags** - IP↔MAC mapping with inconsistency flagging,
  ICMP type/code stats, SYN/ACK/FIN/RST/PSH counters.
- **Hedged heuristic findings** - INFO/LOW/MEDIUM/HIGH findings for things
  like plaintext-protocol usage, scanning-shaped behavior, DNS bursts,
  unusually long DNS labels, **possible DNS tunneling** (many long or
  random-looking subdomains under one parent domain), **possible beaconing**
  (one host connecting to the same destination and port at a near-constant
  interval), **possible DGA** (one host getting NXDOMAIN for many
  random-looking names), **web attack patterns** in HTTP requests (path
  traversal, SQL injection, XSS, command injection / web shells,
  Log4Shell-style JNDI lookups), **scanner and scripted-client
  User-Agents** (sqlmap, Nikto, Nmap, gobuster, curl, python-requests and
  others), **cleartext credentials**, **executables or scripts downloaded
  over HTTP**, large transfers, and ARP inconsistencies.
- **MITRE ATT&CK pointers** - each finding lists the ATT&CK technique(s) it
  may relate to (e.g. T1046 for a port scan, T1568.002 for DGA lookups),
  linked to attack.mitre.org in the HTML report.
- **Hosts to review first** - hosts ranked by the findings attached to them
  (HIGH 10, MEDIUM 5, LOW 2, INFO 0.5 points), so the first host to look at
  is at the top of the report. See
  [Detection Philosophy](#detection-philosophy) below - none of this is a
  verdict.
- **Simple IOC matching** - a flat text file of IPs, domains and JA3/JA3S
  hashes, checked against what showed up in the capture. Domain matching
  is suffix-based (an IOC entry of `example.com` also matches
  `sub.example.com`) and grouped per querying host, so 300 lookups under
  one bad domain are one finding, not 300. IP matching supports both IPv4
  and IPv6. A 32-character hex line (optionally prefixed `ja3:` or
  `ja3s:`) is a TLS fingerprint. See `examples/sample_iocs.txt`.
- **Filters** - `--ip`, `--port`, `--protocol`, combinable, applied
  consistently across the whole analysis (including the summary).
- **Exports** - structured JSON, per-category CSV files, and a
  self-contained offline HTML report (no CDN, no JS framework).

## Installation

```bash
git clone https://github.com/yigitatmaca42/WireScope.git
cd WireScope
python3 -m venv .venv && source .venv/bin/activate
pip install .
```

For development (tests/lint/type-checking):

```bash
pip install -e ".[dev]"
```

Requires Python 3.11+.

## Quick Start

```bash
# Don't have a capture handy? Generate a small synthetic one:
python examples/generate_sample_pcap.py

wirescope examples/sample_capture.pcap
```

## Usage

```
wirescope <pcap> [options]
```

| Option | Effect |
|---|---|
| *(none)* | Summary + top hosts + top ports + findings |
| `--summary` | Just the capture summary, hosts, and ports |
| `--dns` | DNS query/response table |
| `--http` | Plaintext HTTP transaction table |
| `--tls` | TLS handshake table: SNI, ALPN, JA3, JA3S, negotiated version |
| `--conversations` | Top conversations/flows |
| `--findings` | Heuristic findings and the hosts to review first |
| `--credentials` | Cleartext credentials table (secrets masked) |
| `--reveal-credentials` | Keep passwords in full in the terminal and every report |
| `--ip IP` | Filter to this IP (repeatable) |
| `--port N` | Filter to this port (repeatable) |
| `--protocol NAME` | Filter to this protocol: tcp, udp, dns, http, tls, arp, icmp (repeatable) |
| `--ioc FILE` | Match IPs, domains and JA3/JA3S hashes against a text file of IOCs |
| `--json FILE` | Write a JSON report |
| `--csv DIR` | Write per-category CSV reports into a directory |
| `--html FILE` | Write a standalone offline HTML report |
| `-v` / `-vv` | More verbose logging; `-vv` also shows tracebacks on error |
| `-q` / `--quiet` | Suppress the terminal report (pairs well with `--json`/`--csv`/`--html`) |

Flags combine freely:

```bash
wirescope capture.pcap --dns --http --findings
wirescope capture.pcap --ip 10.0.0.5 --protocol dns
wirescope capture.pcap --json report.json --csv reports/ --html report.html --quiet
wirescope capture.pcap --ioc iocs.txt --findings
wirescope examples/sample_capture.pcap --ioc examples/sample_iocs.txt --findings
wirescope capture.pcap --credentials --reveal-credentials
```

## Screenshots

Real runs against `examples/sample_capture.pcap` with `examples/sample_iocs.txt`.

**HTML report** - findings by severity and the hosts to review first:

![WireScope HTML report: capture overview, findings-by-severity strip and hosts to review first](docs/images/html-report-overview.png)

**HTML report** - findings with evidence and MITRE ATT&CK tags (passwords masked):

![WireScope HTML report: findings with evidence and ATT&CK tags](docs/images/html-report-findings.png)

**Terminal** - `--findings`:

![WireScope terminal output: findings table and hosts to review first](docs/images/terminal-findings.png)

## Example Output

```
$ wirescope examples/sample_capture.pcap --ioc examples/sample_iocs.txt --findings

WireScope  sample_capture.pcap
Packets: 142   Duration: 06:13   Size: 12.04 KB


                                                 Findings (18)
┏━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━┓
┃ Severity ┃ Title                                     ┃ Evidence                                 ┃ Confidence ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━┩
│ HIGH     │ Cleartext credentials observed (FTP)      │ 192.168.1.50 -> 192.168.1.21:21          │ high       │
│          │ ATT&CK T1552, T1040                       │ (USER/PASS): 1 login(s), user(s)         │            │
│          │                                           │ 'backup'; secret 'S*********!' (11       │            │
│          │                                           │ characters, masked).                     │            │
│ HIGH     │ Cleartext credentials observed (HTTP)     │ 192.168.1.50 -> 192.168.1.80:8080 (form  │ high       │
│          │ ATT&CK T1552, T1040                       │ POST): 1 login(s), user(s) 'ops'; secret │            │
│          │                                           │ 'A*********l' (11 characters, masked).   │            │
│ HIGH     │ IOC match: known IP address observed      │ IP 203.0.113.66 matched a supplied IOC   │ high       │
│          │                                           │ entry.                                   │            │
│ HIGH     │ IOC match: known JA3 fingerprint observed │ JA3 2a6c616ea368e4cd68d936eb59e5cde8 -   │ medium     │
│          │                                           │ 192.168.1.50 -> 93.184.216.34 (SNI       │            │
│          │                                           │ secure.example.net).                     │            │
│ HIGH     │ IOC match: known domain observed          │ 30 names under 'exfil-demo.invalid',     │ high       │
│          │                                           │ e.g.                                     │            │
│          │                                           │ '0130acc2eb5ba568aa0a31cb0d4b8fe450508a… │            │
│          │                                           │ queried by 192.168.1.50 matched a        │            │
│          │                                           │ supplied IOC entry (30 queries).         │            │
│ MEDIUM   │ Executable or script downloaded over HTTP │ 192.168.1.80 <- 192.168.1.66: 1          │ medium     │
│          │ ATT&CK T1105                              │ request(s) for a program/script file, 1  │            │
│          │                                           │ response(s) with an executable/script    │            │
│          │                                           │ Content-Type. Example: 'GET              │            │
│          │                                           │ http://192.168.1.66:8000/linpeas.sh'.    │            │
│ MEDIUM   │ Host contacted many distinct destination  │ 192.168.1.99 contacted 30 distinct       │ medium     │
│          │ ports                                     │ destination ports.                       │            │
│          │ ATT&CK T1046                              │                                          │            │
│ MEDIUM   │ Many NXDOMAIN answers for one host        │ 192.168.1.88 got NXDOMAIN for 18         │ medium     │
│          │ (possible DGA)                            │ distinct names, average label entropy    │            │
│          │ ATT&CK T1568.002                          │ 3.05 bits/char. Example:                 │            │
│          │                                           │ 'aklpnkmhoqz.com'.                       │            │
│ MEDIUM   │ Possible DNS tunneling                    │ exfil-demo.invalid: 30 unique            │ medium     │
│          │ ATT&CK T1071.004, T1048                   │ subdomains, avg length 48, avg entropy   │            │
│          │                                           │ 3.74 bits/char. 30 of the queries were   │            │
│          │                                           │ TXT/NULL. Example:                       │            │
│          │                                           │ '7de436504761f8b952a4567d8c4493ce901ac8… │            │
│          │                                           │ Queried by 192.168.1.50 (30 of 30        │            │
│          │                                           │ queries).                                │            │
│ MEDIUM   │ Possible beaconing (periodic connections) │ 192.168.1.77 -> 203.0.113.66:8443/TCP:   │ medium     │
│          │ ATT&CK T1071                              │ 12 connections, every ~30.0s (jitter     │            │
│          │                                           │ ±0.3s, 1%).                              │            │
│ MEDIUM   │ Security scanner / attack tool User-Agent │ 192.168.1.66: 3 request(s) with          │ medium     │
│          │ (sqlmap)                                  │ User-Agent 'sqlmap/1.8.2#stable          │            │
│          │ ATT&CK T1595.002                          │ (https://sqlmap.org)'.                   │            │
│ MEDIUM   │ Web attack pattern in HTTP request (SQL   │ 192.168.1.66 -> 192.168.1.80: 3          │ medium     │
│          │ injection)                                │ request(s). Example:                     │            │
│          │ ATT&CK T1190                              │ "/item.php?id=1%27%20AND%201%3D1--%20-   │            │
│          │                                           │ (decoded: /item.php?id=1' AND 1=1-- -)". │            │
│ MEDIUM   │ Web attack pattern in HTTP request (path  │ 192.168.1.66 -> 192.168.1.80: 1          │ medium     │
│          │ traversal)                                │ request(s). Example:                     │            │
│          │ ATT&CK T1190                              │ '/../../../../etc/passwd'.               │            │
│ LOW      │ Plaintext FTP traffic observed            │ 2 packet(s) to destination port 21.      │ medium     │
│ LOW      │ Plaintext HTTP traffic observed           │ 8 plaintext HTTP request(s) observed.    │ high       │
│ INFO     │ NXDOMAIN responses observed               │ 19 NXDOMAIN response(s) observed.        │ high       │
│ INFO     │ Scripted HTTP client User-Agent (Wget)    │ 192.168.1.80: 1 request(s) with          │ medium     │
│          │                                           │ User-Agent 'Wget/1.21.2'.                │            │
│ INFO     │ Scripted HTTP client User-Agent           │ 192.168.1.66: 2 request(s) with          │ medium     │
│          │ (python-requests)                         │ User-Agent 'python-requests/2.31.0'.     │            │
└──────────┴───────────────────────────────────────────┴──────────────────────────────────────────┴────────────┘
WireScope is a triage aid, not an IDS - findings are hedged hypotheses for review, not confirmed verdicts.

                                             Hosts to review first
┏━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Host         ┃ Top    ┃ Score ┃ Findings ┃ Why                                                               ┃
┡━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ 192.168.1.50 │ HIGH   │    45 │        5 │ Cleartext credentials observed (FTP); Cleartext credentials       │
│              │        │       │          │ observed (HTTP); IOC match: known JA3 fingerprint observed (+2    │
│              │        │       │          │ more)                                                             │
│ 192.168.1.66 │ MEDIUM │  15.5 │        4 │ Security scanner / attack tool User-Agent (sqlmap); Web attack    │
│              │        │       │          │ pattern in HTTP request (SQL injection); Web attack pattern in    │
│              │        │       │          │ HTTP request (path traversal) (+1 more)                           │
│ 203.0.113.66 │ HIGH   │    10 │        1 │ IOC match: known IP address observed                              │
│ 192.168.1.80 │ MEDIUM │   5.5 │        2 │ Executable or script downloaded over HTTP; Scripted HTTP client   │
│              │        │       │          │ User-Agent (Wget)                                                 │
│ 192.168.1.77 │ MEDIUM │     5 │        1 │ Possible beaconing (periodic connections)                         │
└──────────────┴────────┴───────┴──────────┴───────────────────────────────────────────────────────────────────┘
Ranked by findings per host (HIGH 10, MEDIUM 5, LOW 2, INFO 0.5) - where to look first, not a verdict.
```

(A real run against `examples/sample_capture.pcap` in a 112-column
terminal. The sample is synthetic and deliberately contains a bit of
everything - a port-scan burst, hex-encoded DNS TXT queries, a host
checking in every 30 seconds, DGA-style lookups, sqlmap-style requests,
an FTP and an HTTP form login, and a web server fetching a shell script -
so each heuristic has something to fire on. `examples/sample_iocs.txt`
lists one IP, one domain and one JA3 hash from it. Add `--tls` for the
JA3/JA3S table and `--credentials` for the login table.)

## Reports

- **JSON** (`--json report.json`) - stable top-level keys: `capture`,
  `statistics`, `hosts`, `ports` (`source`/`destination`), `conversations`,
  `dns`, `http`, `tls`, `credentials`, `arp`, `findings`, `host_triage`. Field-by-field reference:
  [docs/report-schema.md](docs/report-schema.md).
- **CSV** (`--csv reports/`) - `hosts.csv`, `ports.csv`,
  `conversations.csv`, `dns.csv`, `http.csv`, `tls.csv`, `credentials.csv`,
  `findings.csv`, `host_triage.csv`.
- **HTML** (`--html report.html`) - a single offline file: capture
  overview with a findings-by-severity strip, the hosts to review first,
  an SVG packets-over-time timeline, protocol distribution, top
  hosts/ports, DNS/HTTP/TLS tables, cleartext credentials, conversations,
  and findings with ATT&CK links. Works on phone screens too. No
  external CDN, no JS framework - pure HTML/CSS plus a little inline SVG.

## Architecture

```
wirescope/
├── models.py            # Plain dataclasses - the only thing every other module shares
├── filters.py            # --ip/--port/--protocol inclusion filtering
├── exceptions.py          # WireScopeError hierarchy -> clean CLI errors, no raw tracebacks
├── analyzer.py            # Streaming packet engine (Scapy PcapReader) -> AnalysisResult (FACTS)
├── protocols/
│   ├── dns.py             # DNS query/response parsing (Scapy's DNS layer)
│   ├── http.py            # Plaintext HTTP request/response parsing (hand-rolled, no scapy_http)
│   ├── tls.py             # TLS Client/ServerHello: SNI, ALPN, JA3, JA3S (hand-rolled, no cert parsing)
│   ├── arp.py             # ARP request/reply -> IP/MAC events
│   ├── icmp.py             # ICMP type/code events
│   └── tcp.py              # TCP flag events
├── detection/
│   ├── heuristics.py       # FACTS -> hedged INTERPRETATIONS (Finding objects)
│   └── ioc.py               # Flat-file IP/domain/JA3 IOC matching
├── exporters/
│   ├── json_exporter.py     # Stable JSON schema
│   ├── csv_exporter.py       # Per-category CSV files
│   └── html_exporter.py       # Offline HTML report (inline SVG bar charts/timeline)
├── reporting.py              # Rich terminal tables
├── utils/                    # formatting, well-known ports, entropy, timeline bucketing
└── cli.py                    # Typer CLI wiring everything together
```

The analyzer never imports the detection or reporting layers, and the
protocol parsers never see `AnalysisResult` - each layer only depends on
the one below it. That's what section 46 of this project's spec called the
FACTS/INTERPRETATION split, and it's enforced by import direction, not just
convention.

## Detection Philosophy

**WireScope is a triage aid, not an intrusion detection system.** Every
finding is a hypothesis for a human analyst to check, phrased with words
like *Possible*, *Potential*, *Observed*, or *review recommended* - never
*detected* or *confirmed*. The thresholds behind them (SYN-ratio cutoffs,
"many ports" counts, DNS burst sizes, entropy cutoffs) are simple constants
chosen to be reasonable starting points, not values tuned against a real
traffic baseline. Expect false positives on legitimate NAT gateways, DHCP
churn, CDNs, and busy servers. See [SECURITY.md](SECURITY.md) for more on
what WireScope does and doesn't claim.

Two of the heuristics deserve a specific note:

- **Beaconing** looks at TCP connection attempts (SYN without ACK) per
  source, destination and port. At least 6 connections, a mean interval of
  5 seconds or more, and a jitter (standard deviation / mean) of 15% or
  less raise a finding. Update checkers, monitoring agents and keep-alive
  polling look exactly like this, and malware that randomizes its sleep
  time heavily will not. UDP beacons are not covered.
- **DNS tunneling** groups queries by their last two labels as the parent
  domain (deliberately naive, no public-suffix list), and needs 25 or more
  unique subdomains that are long (20+ characters on average) or
  random-looking (3.5+ bits of entropy per character). CDNs, anti-spam
  lookups and telemetry services can trip it.
- **Possible DGA** needs 15 or more distinct NXDOMAIN names for one host.
  It is MEDIUM when the names look random (average entropy of the label
  left of the TLD of 3.0+ bits/char) and LOW otherwise, since typos and
  misconfigured software also cause NXDOMAINs.
- **Web attack patterns** check only the request URL (URL-decoded twice,
  as double encoding is a common evasion) and the User-Agent. Headers
  other than User-Agent and request bodies are not parsed, and a request
  that matches is an attempt, not a compromise.
- **User-Agent** findings are easy to evade: real attackers often change
  the User-Agent, so the absence of a finding proves nothing.
- **ATT&CK tags** say which technique a finding *could* be evidence of if
  it turns out to be malicious. They are a pointer for further reading,
  not a classification of what happened.
- **Host triage** scores are a plain sum of finding severities. A victim
  host can rank high (its password leaked, it talked to a bad IP), and so
  can an attacker - the ranking only says where to look first.

## Known Limitations

- IOC matching covers IPs, domains and JA3/JA3S hashes - no file-hash or
  URL IOCs.
- TLS support covers SNI, ALPN, record and negotiated versions, JA3 and
  JA3S: no X.509 certificate parsing, no JA4 fingerprinting, no
  decryption. A ClientHello split across several TCP segments is not
  reassembled, so it gets SNI only when the SNI is in the first segment,
  and no JA3.
- TCP streams are not reassembled in general: an HTTP request line split
  across segments, a web attack payload in a later segment, or a login
  form body sent in a separate packet from its headers is not seen.
- Credential extraction does not cover Telnet keystrokes, SMTP `AUTH
  LOGIN` (multi-step), NTLM/Kerberos, or HTTP Digest auth.
- No HTTP file/object extraction.
- Scapy is the only packet backend (no PyShark/tshark).
- Terminal-only: no TUI or GUI. HTML reports are static.
- Heuristic thresholds are untuned starting points and will produce false
  positives on real-world traffic.

## Roadmap

Shipped in 1.0.0: the initial feature set. Shipped in 1.1.0: JA3, JA3S,
ALPN and negotiated TLS version, TLS and HTTP on any port, JA3/JA3S IOCs,
cleartext credential extraction, MITRE ATT&CK pointers, host triage, and
the beaconing, DNS tunneling, DGA, web attack pattern, executable download
and User-Agent heuristics.

WireScope follows [Semantic Versioning](https://semver.org/): `1.0.x` for
backward-compatible fixes, `1.x.0` for new backward-compatible features,
`2.0.0` for breaking CLI/report-schema changes or major architecture
changes. The JSON report has its own `schema_version` (see
[docs/report-schema.md](docs/report-schema.md)), separate from the package
version.

Planned (none of this is implemented yet - it is listed here so it is not
silently implied by a feature that only sort-of works):

- **1.x** - IOC hash/URL support, PyShark/tshark as an alternate backend,
  TLS certificate (X.509) parsing, JA4 fingerprinting, TCP stream
  reassembly, plaintext
  HTTP file/object extraction, HTML report interactivity, TUI
- **2.0** - Plugin architecture, GUI (large architectural changes)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

See [SECURITY.md](SECURITY.md) - in particular, treat any PCAP you feed
into WireScope (or any tool built on Scapy) as untrusted input, and never
share a real capture without reviewing what's inside it first (see
[SECURITY.md](SECURITY.md#data-privacy)).

## License

[MIT](LICENSE) - Yiğit Atmaca.
