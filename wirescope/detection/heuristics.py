"""Forensic heuristics: turning the analyzer's FACTS into hedged, reviewable
INTERPRETATIONS.

WireScope is a triage aid, not an IDS. Every finding here is phrased as a
possibility for a human analyst to check, never as a verdict - see the
project's README "Detection Philosophy" section and SECURITY.md. None of
these thresholds are tuned against real-world traffic baselines; they are
reasonable starting points and are expected to produce false positives on
some legitimate traffic (e.g. NAT gateways, DHCP churn, CDNs).
"""

from __future__ import annotations

import math
import re
import statistics
from collections import Counter
from urllib.parse import unquote_plus

from wirescope.detection.attack import annotate
from wirescope.models import AnalysisResult, Finding, Severity
from wirescope.utils.ports import PLAINTEXT_PORTS

# Tunable thresholds - intentionally simple constants, not learned/adaptive.
SYN_ONLY_MIN_COUNT = 20
SYN_TO_ACK_RATIO_THRESHOLD = 5.0
MANY_PORTS_THRESHOLD = 15
MANY_PEERS_THRESHOLD = 20
DNS_BURST_THRESHOLD = 100
LONG_DNS_LABEL_LENGTH = 50
LARGE_TRANSFER_BYTES = 50 * 1024 * 1024  # 50 MB
UNCOMMON_PORT_PACKET_THRESHOLD = 50
HIGH_ENTROPY_PACKET_THRESHOLD = 20

# Beaconing: repeated TCP connection attempts from one host to the same
# destination and port at a near-constant interval.
BEACON_MIN_CONNECTIONS = 6
BEACON_MIN_INTERVAL_SECONDS = 5.0
BEACON_MAX_JITTER_RATIO = 0.15  # stdev / mean of the intervals

# DNS tunneling: many distinct, long or random-looking subdomains under one
# parent domain.
DNS_TUNNEL_MIN_UNIQUE_SUBDOMAINS = 25
DNS_TUNNEL_MIN_AVG_SUBDOMAIN_LENGTH = 20
DNS_TUNNEL_MIN_AVG_ENTROPY = 3.5  # bits per character

# Possible DGA: one host getting NXDOMAIN for many different names.
DGA_MIN_NXDOMAIN_NAMES = 15
DGA_RANDOM_LABEL_ENTROPY = 3.0

# HTTP User-Agent substrings (lowercase). Offensive tools first: seeing one
# of these is a stronger signal than a generic scripting client.
ATTACK_TOOL_USER_AGENTS = {
    "sqlmap": "sqlmap", "nikto": "Nikto", "nmap scripting engine": "Nmap NSE",
    "masscan": "masscan", "gobuster": "gobuster", "dirbuster": "DirBuster",
    "wfuzz": "wfuzz", "fuzz faster u fool": "ffuf", "ffuf": "ffuf",
    "hydra": "THC Hydra", "zgrab": "zgrab", "nuclei": "Nuclei", "wpscan": "WPScan",
    "acunetix": "Acunetix", "netsparker": "Netsparker", "burp": "Burp Suite",
}
SCRIPTED_USER_AGENTS = {
    "curl/": "curl", "wget/": "Wget", "python-requests": "python-requests",
    "python-urllib": "Python urllib", "aiohttp": "aiohttp", "go-http-client": "Go net/http",
    "windowspowershell": "PowerShell", "powershell": "PowerShell", "libwww-perl": "libwww-perl",
    "java/": "Java", "okhttp": "OkHttp", "httpie": "HTTPie",
}

_SEVERITY_ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2, Severity.INFO: 3}


def _plaintext_protocol_findings(result: AnalysisResult) -> list[Finding]:
    findings: list[Finding] = []

    if result.http_transactions:
        requests = [t for t in result.http_transactions if t.direction == "request"]
        findings.append(
            Finding(
                title="Plaintext HTTP traffic observed",
                severity=Severity.LOW,
                description=(
                    "HTTP requests were observed in plaintext. Any credentials, "
                    "session cookies, or sensitive data in these requests would be "
                    "visible to anyone able to capture this traffic."
                ),
                evidence=f"{len(requests)} plaintext HTTP request(s) observed.",
                confidence="high",
            )
        )

    for port, name in PLAINTEXT_PORTS.items():
        if name == "HTTP":
            continue  # covered above with more detail
        stats = result.ports_dst.get((port, "TCP"))
        if stats and stats.packet_count > 0:
            findings.append(
                Finding(
                    title=f"Plaintext {name} traffic observed",
                    severity=Severity.MEDIUM if name == "Telnet" else Severity.LOW,
                    description=(
                        f"Traffic to port {port} ({name}) was observed. {name} does not "
                        "encrypt its traffic; credentials sent over it would be exposed."
                    ),
                    evidence=f"{stats.packet_count} packet(s) to destination port {port}.",
                    confidence="medium",
                )
            )

    return findings


def _uncommon_port_findings(result: AnalysisResult) -> list[Finding]:
    findings: list[Finding] = []
    # Replies travel to the client's ephemeral port, so ports_dst also holds
    # client ports. A conversation's dst_port is the side that was contacted
    # first (the service), so only those ports are reported. If the
    # conversation table hit its limit that view is incomplete, and every
    # port is considered as before.
    service_ports = {(c.dst_port, c.protocol) for c in result.conversations.values()}
    filter_to_services = bool(result.conversations) and not result.limits.conversations_truncated
    for stats in result.ports_dst.values():
        if stats.service_name is not None:
            continue
        if stats.packet_count < UNCOMMON_PORT_PACKET_THRESHOLD:
            continue
        if filter_to_services and (stats.port, stats.protocol) not in service_ports:
            continue
        findings.append(
            Finding(
                title="Traffic to an uncommon port",
                severity=Severity.INFO,
                description=(
                    "A meaningful volume of traffic was observed on a port with no "
                    "well-known service mapping. This is common for custom "
                    "applications and is not inherently suspicious."
                ),
                evidence=f"Port {stats.port}/{stats.protocol}: {stats.packet_count} packets.",
                confidence="low",
            )
        )
    return findings


def _scanning_behavior_findings(result: AnalysisResult) -> list[Finding]:
    findings: list[Finding] = []

    tfs = result.tcp_flag_stats
    if tfs.syn_only >= SYN_ONLY_MIN_COUNT:
        ratio = tfs.syn_only / tfs.ack if tfs.ack else float(tfs.syn_only)
        if ratio >= SYN_TO_ACK_RATIO_THRESHOLD:
            findings.append(
                Finding(
                    title="High SYN-to-ACK ratio",
                    severity=Severity.MEDIUM,
                    description=(
                        "A high proportion of TCP packets were SYN packets with no "
                        "matching ACK activity. Potential scanning behavior - review "
                        "recommended. This can also occur with aggressive connection "
                        "retries or an asymmetric capture vantage point."
                    ),
                    evidence=f"{tfs.syn_only} SYN-only packets vs {tfs.ack} ACK packets (ratio {ratio:.1f}).",
                    confidence="medium",
                )
            )

    dest_ports_by_src: dict[str, set[int]] = {}
    peers_by_src: dict[str, set[str]] = {}
    for convo in result.conversations.values():
        if convo.dst_port is not None:
            dest_ports_by_src.setdefault(convo.src_ip, set()).add(convo.dst_port)
        peers_by_src.setdefault(convo.src_ip, set()).add(convo.dst_ip)

    for host, ports in dest_ports_by_src.items():
        if len(ports) >= MANY_PORTS_THRESHOLD:
            findings.append(
                Finding(
                    title="Host contacted many distinct destination ports",
                    severity=Severity.MEDIUM,
                    description=(
                        "One host initiated conversations to an unusually large number "
                        "of distinct destination ports. Potential scanning behavior - "
                        "review recommended."
                    ),
                    evidence=f"{host} contacted {len(ports)} distinct destination ports.",
                    confidence="medium",
                    host=host,
                )
            )

    for host, peers in peers_by_src.items():
        if len(peers) >= MANY_PEERS_THRESHOLD:
            findings.append(
                Finding(
                    title="Host communicated with many unique peers",
                    severity=Severity.LOW,
                    description=(
                        "One host initiated conversations with an unusually large "
                        "number of distinct destination hosts. This can indicate "
                        "scanning, a busy server, or a proxy/gateway - review "
                        "recommended."
                    ),
                    evidence=f"{host} contacted {len(peers)} distinct peer hosts.",
                    confidence="low",
                    host=host,
                )
            )

    return findings


def _dns_findings(result: AnalysisResult) -> list[Finding]:
    findings: list[Finding] = []
    queries = [r for r in result.dns_records if not r.is_response]

    queries_by_source: dict[str, int] = {}
    for record in queries:
        queries_by_source[record.source] = queries_by_source.get(record.source, 0) + 1
    for host, count in queries_by_source.items():
        if count >= DNS_BURST_THRESHOLD:
            findings.append(
                Finding(
                    title="DNS query burst from a single host",
                    severity=Severity.LOW,
                    description=(
                        "One host issued an unusually large number of DNS queries. "
                        "This can be normal for a DNS resolver or busy client, or can "
                        "indicate malware beaconing / domain generation algorithm "
                        "activity - review recommended."
                    ),
                    evidence=f"{host} issued {count} DNS queries.",
                    confidence="low",
                    host=host,
                )
            )

    long_label_examples: list[str] = []
    for record in queries:
        labels = record.query_name.split(".")
        if any(len(label) >= LONG_DNS_LABEL_LENGTH for label in labels):
            long_label_examples.append(record.query_name)
    if long_label_examples:
        findings.append(
            Finding(
                title="Unusually long DNS label observed",
                severity=Severity.MEDIUM,
                description=(
                    "One or more DNS queries contained an unusually long label. "
                    "This is a weak, well-known signal for possible DNS tunneling, "
                    "but is also produced by some legitimate CDN/anti-spam/tracking "
                    "systems - unconfirmed, review recommended."
                ),
                evidence=f"Example: {long_label_examples[0]!r} ({len(long_label_examples)} total).",
                confidence="low",
            )
        )

    nxdomain_count = sum(1 for r in result.dns_records if r.is_response and r.response_code == "NXDOMAIN")
    if nxdomain_count:
        findings.append(
            Finding(
                title="NXDOMAIN responses observed",
                severity=Severity.INFO,
                description="One or more DNS queries resolved to NXDOMAIN (non-existent domain).",
                evidence=f"{nxdomain_count} NXDOMAIN response(s) observed.",
                confidence="high",
            )
        )

    return findings


def _beaconing_findings(result: AnalysisResult) -> list[Finding]:
    findings: list[Finding] = []
    for (src, dst, dport), starts in result.connection_starts.items():
        if len(starts) < BEACON_MIN_CONNECTIONS:
            continue
        times = sorted(starts)
        intervals = [b - a for a, b in zip(times, times[1:], strict=False)]
        # SYN retransmissions (sub-second repeats) are not new connections.
        intervals = [i for i in intervals if i >= 1.0]
        if len(intervals) < BEACON_MIN_CONNECTIONS - 1:
            continue
        mean = statistics.fmean(intervals)
        if mean < BEACON_MIN_INTERVAL_SECONDS:
            continue
        jitter = statistics.pstdev(intervals)
        ratio = jitter / mean
        if ratio > BEACON_MAX_JITTER_RATIO:
            continue
        findings.append(
            Finding(
                title="Possible beaconing (periodic connections)",
                severity=Severity.MEDIUM,
                description=(
                    "One host repeatedly opened connections to the same destination "
                    "and port at a near-constant interval. Regular check-ins like this "
                    "are typical of malware command-and-control beacons, but also of "
                    "legitimate software: update checks, monitoring agents, NTP-like "
                    "polling, keep-alives - unconfirmed, review recommended."
                ),
                evidence=(
                    f"{src} -> {dst}:{dport}/TCP: {len(intervals) + 1} connections, "
                    f"every ~{mean:.1f}s (jitter ±{jitter:.1f}s, {ratio:.0%})."
                ),
                confidence="medium" if len(intervals) + 1 >= 2 * BEACON_MIN_CONNECTIONS else "low",
                host=src,
                timestamp=times[0],
            )
        )
    return findings


def _char_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _split_parent(name: str) -> tuple[str, str] | None:
    """Split a query name into (subdomain part, parent domain), using the
    last two labels as the parent. This is deliberately naive (no public
    suffix list), so e.g. "x.example.co.uk" groups under "co.uk"."""
    labels = [label for label in name.lower().rstrip(".").split(".") if label]
    if len(labels) < 3:
        return None
    return ".".join(labels[:-2]), ".".join(labels[-2:])


def _dns_tunneling_findings(result: AnalysisResult) -> list[Finding]:
    findings: list[Finding] = []
    subdomains: dict[str, set[str]] = {}
    txt_queries: Counter[str] = Counter()
    queriers: dict[str, Counter[str]] = {}
    for record in result.dns_records:
        if record.is_response:
            continue
        split = _split_parent(record.query_name)
        if split is None:
            continue
        sub, parent = split
        subdomains.setdefault(parent, set()).add(sub)
        queriers.setdefault(parent, Counter())[record.source] += 1
        if record.query_type in ("TXT", "NULL"):
            txt_queries[parent] += 1

    for parent, subs in subdomains.items():
        if len(subs) < DNS_TUNNEL_MIN_UNIQUE_SUBDOMAINS:
            continue
        avg_len = statistics.fmean(len(s) for s in subs)
        avg_entropy = statistics.fmean(_char_entropy(s.replace(".", "")) for s in subs)
        if avg_len < DNS_TUNNEL_MIN_AVG_SUBDOMAIN_LENGTH and avg_entropy < DNS_TUNNEL_MIN_AVG_ENTROPY:
            continue
        example = max(subs, key=len)
        txt_note = f" {txt_queries[parent]} of the queries were TXT/NULL." if txt_queries[parent] else ""
        # Usually a single infected host does this; through a local resolver
        # the "source" may be the resolver itself, so say how many there were.
        top_host, top_count = queriers[parent].most_common(1)[0]
        total = sum(queriers[parent].values())
        others = len(queriers[parent]) - 1
        who = f"Queried by {top_host} ({top_count} of {total} queries"
        who += f"; {others} other host(s))." if others else ")."
        findings.append(
            Finding(
                title="Possible DNS tunneling",
                severity=Severity.MEDIUM,
                description=(
                    "Many distinct, long or random-looking subdomains were queried "
                    "under a single parent domain. Encoding data into DNS names this "
                    "way is how DNS tunneling and DNS-based exfiltration work, but CDNs, "
                    "anti-spam and telemetry services can look similar - unconfirmed, "
                    "review recommended."
                ),
                evidence=(
                    f"{parent}: {len(subs)} unique subdomains, avg length {avg_len:.0f}, "
                    f"avg entropy {avg_entropy:.2f} bits/char.{txt_note} "
                    f"Example: {example + '.' + parent!r}. {who}"
                ),
                confidence="medium" if avg_len >= DNS_TUNNEL_MIN_AVG_SUBDOMAIN_LENGTH and avg_entropy >= DNS_TUNNEL_MIN_AVG_ENTROPY else "low",
                host=top_host,
            )
        )
    return findings


def _dga_findings(result: AnalysisResult) -> list[Finding]:
    """Many distinct NXDOMAIN answers to one host. Responses travel server
    -> client, so the client is the response's destination."""
    names_by_host: dict[str, set[str]] = {}
    for record in result.dns_records:
        if record.is_response and record.response_code == "NXDOMAIN":
            names_by_host.setdefault(record.destination, set()).add(record.query_name.lower().rstrip("."))
    findings: list[Finding] = []
    for host, names in names_by_host.items():
        if len(names) < DGA_MIN_NXDOMAIN_NAMES:
            continue
        # The label just left of the TLD is where DGAs put their randomness.
        labels = [n.split(".")[-2] if n.count(".") >= 1 else n for n in names]
        avg_entropy = statistics.fmean(_char_entropy(label) for label in labels)
        randomish = avg_entropy >= DGA_RANDOM_LABEL_ENTROPY
        findings.append(
            Finding(
                title="Many NXDOMAIN answers for one host (possible DGA)",
                severity=Severity.MEDIUM if randomish else Severity.LOW,
                description=(
                    "One host asked for many different domain names that do not exist. "
                    "Malware using a domain generation algorithm (DGA) does this while "
                    "searching for its live command-and-control domain; typos, broken "
                    "software and some security products can do it too - review "
                    "recommended."
                ),
                evidence=(
                    f"{host} got NXDOMAIN for {len(names)} distinct names, average "
                    f"label entropy {avg_entropy:.2f} bits/char. Example: {sorted(names)[0]!r}."
                ),
                confidence="medium" if randomish else "low",
                host=host,
            )
        )
    return findings


# Patterns looked for in the request line (URL-decoded path) and the
# User-Agent. Only those two fields are parsed, so payloads in other headers
# or in request bodies are not seen. Ordered: the first match names the
# category for that request.
WEB_ATTACK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Log4Shell / JNDI lookup", re.compile(r"\$\{\s*(jndi|\$\{|lower:|upper:|::-|env:)", re.IGNORECASE)),
    ("path traversal", re.compile(r"(\.\.[/\\])|(/etc/(passwd|shadow))|(win\.ini)|(boot\.ini)", re.IGNORECASE)),
    (
        "SQL injection",
        re.compile(
            r"(union(\s|/\*.*?\*/)+(all\s+)?select)|(\b(or|and)\b\s*'?\d+'?\s*=\s*'?\d+)|('\s*(or|and)\s*'[^']*'\s*=\s*')"
            r"|(\b(sleep|benchmark|pg_sleep)\s*\()|(information_schema)|(waitfor\s+delay)",
            re.IGNORECASE,
        ),
    ),
    ("cross-site scripting", re.compile(r"(<\s*script)|(javascript:)|(\bon(error|load)\s*=)|(<\s*svg)", re.IGNORECASE)),
    (
        "command injection / web shell",
        re.compile(r"([;|`]\s*(id|whoami|uname|cat|ls|wget|curl|nc|bash|sh)\b(?!=))|(\$\()|(/bin/(ba)?sh)|([?&](cmd|exec|command)=)", re.IGNORECASE),
    ),
]


def _web_attack_category(text: str) -> str | None:
    for category, pattern in WEB_ATTACK_PATTERNS:
        if pattern.search(text):
            return category
    return None


def _web_attack_findings(result: AnalysisResult) -> list[Finding]:
    hits: dict[tuple[str, str, str], list[str]] = {}
    for t in result.http_transactions:
        if t.direction != "request":
            continue
        path = t.path or ""
        decoded = unquote_plus(unquote_plus(path))  # double-encoding is a common evasion
        category = _web_attack_category(decoded) or _web_attack_category(t.user_agent or "")
        if category is None:
            continue
        if _web_attack_category(decoded):
            shown = path if decoded == path else f"{path} (decoded: {decoded})"
        else:
            shown = f"User-Agent {t.user_agent}"
        hits.setdefault((t.src_ip, t.dst_ip, category), []).append(shown)

    findings: list[Finding] = []
    for (src, dst, category), samples in sorted(hits.items()):
        example = samples[0]
        if len(example) > 200:
            example = example[:197] + "..."
        findings.append(
            Finding(
                title=f"Web attack pattern in HTTP request ({category})",
                severity=Severity.MEDIUM,
                description=(
                    "A plaintext HTTP request contained a pattern typical of an attack "
                    "attempt. A request is not a compromise: most such probes fail, and "
                    "scanners send them automatically. Check the server's response and "
                    "logs - review recommended. Only the URL and User-Agent are checked."
                ),
                evidence=f"{src} -> {dst}: {len(samples)} request(s). Example: {example!r}.",
                confidence="medium",
                host=src,
            )
        )
    return findings


def _credential_findings(result: AnalysisResult) -> list[Finding]:
    groups: dict[tuple[str, str, str, int | None], list] = {}
    for c in result.credentials:
        groups.setdefault((c.protocol, c.src_ip, c.dst_ip, c.dst_port), []).append(c)
    findings: list[Finding] = []
    for (protocol, src, dst, dport), creds in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2], kv[0][3] or 0)):
        users: list[str] = []
        for c in creds:
            label = c.username if c.username is not None else "(unknown user)"
            if label not in users:
                users.append(label)
        first = creds[0]
        shown_users = ", ".join(repr(u) for u in users[:3]) + (f" and {len(users) - 3} more" if len(users) > 3 else "")
        anonymous = all(c.kind == "anonymous login" for c in creds)
        findings.append(
            Finding(
                title=f"Cleartext credentials observed ({protocol})",
                severity=Severity.LOW if anonymous else Severity.HIGH,
                description=(
                    "A username and password appear to have crossed the network "
                    "unencrypted. Anyone who can capture this traffic can read them. "
                    "Treat the account as exposed and check whether the login "
                    "succeeded - review recommended."
                    + (" These look like anonymous logins." if anonymous else "")
                ),
                evidence=(
                    f"{src} -> {dst}:{dport} ({first.kind}): {len(creds)} login(s), user(s) {shown_users}; "
                    f"secret {first.secret!r} ({first.secret_length} characters"
                    + (", masked)." if first.masked else ").")
                ),
                confidence="high",
                host=src,
                timestamp=first.timestamp,
            )
        )
    return findings


# File extensions and content types for programs and scripts. Fetching one
# over plaintext HTTP is how droppers and post-exploitation tooling often
# arrive (and also how some legitimate installers work).
EXECUTABLE_EXTENSIONS = (
    ".exe", ".dll", ".scr", ".msi", ".com", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe",
    ".hta", ".jar", ".sh", ".elf", ".bin", ".apk", ".py", ".pl", ".lnk", ".iso", ".so",
)
EXECUTABLE_CONTENT_TYPES = (
    "application/x-msdownload", "application/x-dosexec", "application/x-msdos-program",
    "application/x-executable", "application/x-elf", "application/x-sharedlib",
    "application/x-sh", "application/x-shellscript", "application/java-archive",
    "application/vnd.android.package-archive", "application/hta", "application/x-ms-installer",
    "application/x-msi", "text/x-shellscript", "application/x-powershell",
)


def _download_findings(result: AnalysisResult) -> list[Finding]:
    # (client, server) -> [requests for such files], [responses serving them].
    # A request and its response describe the same transfer, so they are
    # counted separately rather than added up.
    requests: dict[tuple[str, str], list[str]] = {}
    responses: dict[tuple[str, str], list[str]] = {}
    for t in result.http_transactions:
        if t.direction == "request" and t.path:
            bare = t.path.split("?", 1)[0].split("#", 1)[0].lower()
            if bare.endswith(EXECUTABLE_EXTENSIONS):
                host = t.host or t.dst_ip
                requests.setdefault((t.src_ip, t.dst_ip), []).append(f"{t.method or 'GET'} http://{host}{t.path}")
        elif t.direction == "response" and t.content_type:
            ctype = t.content_type.split(";", 1)[0].strip().lower()
            if ctype in EXECUTABLE_CONTENT_TYPES:
                responses.setdefault((t.dst_ip, t.src_ip), []).append(f"Content-Type {ctype}")
    findings: list[Finding] = []
    for client, server in sorted(set(requests) | set(responses)):
        reqs = requests.get((client, server), [])
        resps = responses.get((client, server), [])
        example = (reqs or resps)[0]
        if len(example) > 160:
            example = example[:157] + "..."
        parts = []
        if reqs:
            parts.append(f"{len(reqs)} request(s) for a program/script file")
        if resps:
            parts.append(f"{len(resps)} response(s) with an executable/script Content-Type")
        findings.append(
            Finding(
                title="Executable or script downloaded over HTTP",
                severity=Severity.MEDIUM,
                description=(
                    "A program or script was requested or served over plaintext HTTP. "
                    "Malware droppers and attackers pulling in tools often do this; so "
                    "do some installers and update mechanisms - review recommended. "
                    "The file itself is not extracted or checked."
                ),
                evidence=f"{client} <- {server}: {', '.join(parts)}. Example: {example!r}.",
                confidence="medium",
                host=client,
            )
        )
    return findings


def _user_agent_findings(result: AnalysisResult) -> list[Finding]:
    tools: dict[tuple[str, str], int] = {}
    scripted: dict[tuple[str, str], int] = {}
    examples: dict[tuple[str, str], str] = {}
    for t in result.http_transactions:
        if t.direction != "request" or not t.user_agent:
            continue
        ua = t.user_agent.lower()
        tool = next((name for key, name in ATTACK_TOOL_USER_AGENTS.items() if key in ua), None)
        if tool:
            key = (t.src_ip, tool)
            tools[key] = tools.get(key, 0) + 1
            examples.setdefault(key, t.user_agent)
            continue
        client = next((name for key, name in SCRIPTED_USER_AGENTS.items() if key in ua), None)
        if client:
            key = (t.src_ip, client)
            scripted[key] = scripted.get(key, 0) + 1
            examples.setdefault(key, t.user_agent)

    findings: list[Finding] = []
    for (src, tool), count in sorted(tools.items()):
        findings.append(
            Finding(
                title=f"Security scanner / attack tool User-Agent ({tool})",
                severity=Severity.MEDIUM,
                description=(
                    "HTTP requests carried the User-Agent of a well-known scanning or "
                    "attack tool. This is often an authorised test, and real attackers "
                    "usually change their User-Agent, so absence proves nothing - "
                    "review recommended."
                ),
                evidence=f"{src}: {count} request(s) with User-Agent {examples[(src, tool)]!r}.",
                confidence="medium",
                host=src,
            )
        )
    for (src, client), count in sorted(scripted.items()):
        findings.append(
            Finding(
                title=f"Scripted HTTP client User-Agent ({client})",
                severity=Severity.INFO,
                description=(
                    "HTTP requests came from a command-line tool or programming "
                    "library rather than a browser. Common for automation and admin "
                    "scripts, and also for malware droppers - noted for awareness."
                ),
                evidence=f"{src}: {count} request(s) with User-Agent {examples[(src, client)]!r}.",
                confidence="medium",
                host=src,
            )
        )
    return findings


def _large_transfer_findings(result: AnalysisResult) -> list[Finding]:
    findings: list[Finding] = []
    for convo in result.conversations.values():
        if convo.byte_count >= LARGE_TRANSFER_BYTES:
            findings.append(
                Finding(
                    title="Large data transfer observed",
                    severity=Severity.INFO,
                    description=(
                        "A single conversation transferred an unusually large amount "
                        "of data. This is often entirely legitimate (downloads, "
                        "backups, streaming) - noted for awareness."
                    ),
                    evidence=(
                        f"{convo.src_ip}:{convo.src_port} <-> {convo.dst_ip}:{convo.dst_port} "
                        f"({convo.protocol}): {convo.byte_count:,} bytes."
                    ),
                    confidence="high",
                )
            )
    return findings


def _arp_findings(result: AnalysisResult) -> list[Finding]:
    findings: list[Finding] = []
    for entry in result.arp_entries.values():
        if len(entry.mac_addresses) > 1:
            findings.append(
                Finding(
                    title="Possible ARP inconsistency",
                    severity=Severity.MEDIUM,
                    description=(
                        "One IP address was observed associated with more than one "
                        "MAC address. This can indicate ARP spoofing, but is also "
                        "produced by DHCP lease changes, NAT, VM migration, or "
                        "failover/HA setups - unconfirmed, review recommended."
                    ),
                    evidence=f"{entry.ip} seen with MAC addresses: {', '.join(sorted(entry.mac_addresses))}.",
                    confidence="low",
                    host=entry.ip,
                )
            )
    return findings


def _entropy_findings(result: AnalysisResult) -> list[Finding]:
    if result.high_entropy_packet_count < HIGH_ENTROPY_PACKET_THRESHOLD:
        return []
    return [
        Finding(
            title="High-entropy payload observed",
            severity=Severity.INFO,
            description=(
                "A number of packets outside of standard TLS/SSH ports carried "
                "payload with high byte-level entropy, consistent with encrypted, "
                "compressed, or otherwise obfuscated data. This is a weak signal "
                "on its own - review recommended, not a confirmed finding."
            ),
            evidence=(
                f"{result.high_entropy_packet_count} high-entropy packet(s) observed "
                f"across {len(result.high_entropy_hosts)} host(s)."
            ),
            confidence="low",
        )
    ]


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Most severe first, then by title, for stable ordering."""
    return sorted(findings, key=lambda f: (_SEVERITY_ORDER[f.severity], f.title))


def run_heuristics(result: AnalysisResult) -> list[Finding]:
    """Run every heuristic and return findings sorted by severity (most
    severe first), then by title for stable ordering."""
    findings: list[Finding] = []
    findings.extend(_plaintext_protocol_findings(result))
    findings.extend(_uncommon_port_findings(result))
    findings.extend(_scanning_behavior_findings(result))
    findings.extend(_dns_findings(result))
    findings.extend(_dns_tunneling_findings(result))
    findings.extend(_beaconing_findings(result))
    findings.extend(_dga_findings(result))
    findings.extend(_user_agent_findings(result))
    findings.extend(_web_attack_findings(result))
    findings.extend(_credential_findings(result))
    findings.extend(_download_findings(result))
    findings.extend(_large_transfer_findings(result))
    findings.extend(_arp_findings(result))
    findings.extend(_entropy_findings(result))

    return sort_findings(annotate(findings))
