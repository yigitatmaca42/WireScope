from __future__ import annotations

import pytest

from wirescope.analyzer import Analyzer
from wirescope.exceptions import (
    CaptureNotFoundError,
    EmptyCaptureError,
    UnsupportedCaptureError,
)
from wirescope.filters import PacketFilter


def test_analyzer_basic_counts(sample_pcap_path):
    result = Analyzer(sample_pcap_path).run()
    assert result.capture.total_packets == 7
    assert result.capture.protocol_counts.arp == 1
    assert result.capture.protocol_counts.udp == 2
    assert result.capture.protocol_counts.tcp == 4

    assert "10.0.0.5" in result.hosts
    assert "93.184.216.34" in result.hosts


def test_analyzer_dns_extraction(sample_pcap_path):
    result = Analyzer(sample_pcap_path).run()
    assert len(result.dns_records) == 2
    query = next(r for r in result.dns_records if not r.is_response)
    assert query.query_name == "example.com"
    response = next(r for r in result.dns_records if r.is_response)
    assert response.answers == ["1.2.3.4"]


def test_analyzer_http_extraction(sample_pcap_path):
    result = Analyzer(sample_pcap_path).run()
    assert len(result.http_transactions) == 1
    http = result.http_transactions[0]
    assert http.method == "GET"
    assert http.path == "/index.html"
    assert http.host == "example.com"


def test_analyzer_conversations_normalize_direction(sample_pcap_path):
    result = Analyzer(sample_pcap_path).run()
    tcp_convos = [c for c in result.conversations.values() if c.protocol == "TCP"]
    assert len(tcp_convos) == 1
    convo = tcp_convos[0]
    assert convo.packet_count == 4  # SYN, SYN-ACK, ACK, HTTP request


def test_analyzer_arp_entries(sample_pcap_path):
    result = Analyzer(sample_pcap_path).run()
    assert "10.0.0.5" in result.arp_entries
    assert result.arp_entries["10.0.0.5"].requests == 1


def test_analyzer_file_not_found():
    with pytest.raises(CaptureNotFoundError):
        Analyzer("/no/such/file.pcap").run()


def test_analyzer_unsupported_extension(tmp_path):
    bad_file = tmp_path / "not_a_pcap.txt"
    bad_file.write_text("hello")
    with pytest.raises(UnsupportedCaptureError):
        Analyzer(bad_file).run()


def test_analyzer_empty_capture(empty_pcap_path):
    with pytest.raises(EmptyCaptureError):
        Analyzer(empty_pcap_path).run()


def test_analyzer_with_ip_filter(sample_pcap_path):
    packet_filter = PacketFilter(ips={"10.0.0.1"})
    result = Analyzer(sample_pcap_path, packet_filter).run()
    # Only DNS packets (to/from 10.0.0.1) should remain.
    assert set(result.hosts) == {"10.0.0.5", "10.0.0.1"}
    assert result.capture.total_packets == 2


def test_analyzer_with_protocol_filter(sample_pcap_path):
    packet_filter = PacketFilter(protocols={"dns"})
    result = Analyzer(sample_pcap_path, packet_filter).run()
    assert result.capture.total_packets == 2
    assert len(result.dns_records) == 2


def test_analyzer_with_port_filter(sample_pcap_path):
    packet_filter = PacketFilter(ports={80})
    result = Analyzer(sample_pcap_path, packet_filter).run()
    assert result.capture.protocol_counts.arp == 0
    assert result.capture.protocol_counts.udp == 0
    assert result.capture.total_packets == 4


def test_a_malformed_packet_does_not_abort_the_whole_analysis(sample_pcap_path, monkeypatch):
    """One packet blowing up inside a protocol parser must not take the
    entire run down with it - the capture has 7 packets and only one (a DNS
    query) will trigger the injected failure."""
    import wirescope.analyzer as analyzer_module

    real_parse_dns = analyzer_module.parse_dns
    calls = {"n": 0}

    def flaky_parse_dns(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise ValueError("simulated malformed DNS layer")
        return real_parse_dns(*args, **kwargs)

    monkeypatch.setattr(analyzer_module, "parse_dns", flaky_parse_dns)

    result = Analyzer(sample_pcap_path).run()

    assert result.capture.total_packets == 7  # every packet still counted
    assert result.malformed_packet_count == 1
    # The DNS response (second DNS packet) should still have parsed fine.
    assert len(result.dns_records) == 1
    # Everything else in the capture (HTTP, ARP, hosts) is unaffected.
    assert len(result.http_transactions) == 1
    assert "10.0.0.5" in result.arp_entries


def test_hosts_truncate_at_limit_and_flag_it():
    from wirescope.models import AnalysisResult, CaptureInfo

    result = AnalysisResult(
        capture=CaptureInfo(file_name="t.pcap", file_size_bytes=0, capture_start=None, capture_end=None)
    )
    result.limits.max_hosts = 2

    Analyzer._update_hosts(result, "10.0.0.1", "10.0.0.2", 100, 1, 2)
    assert result.limits.hosts_truncated is False
    assert len(result.hosts) == 2

    Analyzer._update_hosts(result, "10.0.0.1", "10.0.0.3", 100, 1, 2)
    assert result.limits.hosts_truncated is True
    assert len(result.hosts) == 2  # the new host (10.0.0.3) was not added


def test_ports_truncate_at_limit_and_flag_it():
    from wirescope.models import AnalysisResult, CaptureInfo

    result = AnalysisResult(
        capture=CaptureInfo(file_name="t.pcap", file_size_bytes=0, capture_start=None, capture_end=None)
    )
    result.limits.max_ports = 1

    Analyzer._update_ports(result.ports_dst, 80, "TCP", result.limits)
    assert result.limits.ports_truncated is False
    Analyzer._update_ports(result.ports_dst, 443, "TCP", result.limits)
    assert result.limits.ports_truncated is True
    assert len(result.ports_dst) == 1


def test_analyzer_records_connection_starts_and_flags_beaconing(tmp_path):
    from scapy.layers.inet import IP, TCP
    from scapy.utils import wrpcap

    packets = []
    for i in range(10):
        syn = IP(src="10.0.0.5", dst="203.0.113.10") / TCP(sport=40000 + i, dport=8443, flags="S")
        syn.time = 1_700_000_000 + 60 * i
        packets.append(syn)
    path = tmp_path / "beacon.pcap"
    wrpcap(str(path), packets)

    result = Analyzer(path).run()
    starts = result.connection_starts[("10.0.0.5", "203.0.113.10", 8443)]
    assert len(starts) == 10

    from wirescope.detection.heuristics import run_heuristics

    assert any("beaconing" in f.title for f in run_heuristics(result))


def test_connection_starts_are_bounded_and_flagged():
    from wirescope.models import AnalysisResult, CaptureInfo, CollectionLimits

    result = AnalysisResult(
        capture=CaptureInfo(file_name="x", file_size_bytes=0, capture_start=None, capture_end=None),
        limits=CollectionLimits(max_connection_series=1, max_starts_per_series=2),
    )
    for t in range(5):
        Analyzer._record_connection_start(result, "a", "b", 1, float(t))
    Analyzer._record_connection_start(result, "a", "c", 1, 0.0)
    assert result.connection_starts == {("a", "b", 1): [0.0, 1.0]}
    assert result.limits.connection_starts_truncated is True


def test_tls_on_a_non_standard_port_is_parsed_and_paired_with_server_hello(tmp_path):
    from scapy.layers.inet import IP, TCP
    from scapy.utils import wrpcap
    from test_protocols_tls import _ext, _hello, _server_hello, _sni_ext

    ch = _hello(0x0303, [4865, 4866], _sni_ext(b"panel.example") + _ext(0x002B, b"\x02\x03\x04"))
    sh = _server_hello(0x0303, 4865, _ext(0x002B, (0x0304).to_bytes(2, "big")))
    packets = [
        IP(src="10.0.0.5", dst="198.51.100.7") / TCP(sport=51111, dport=8443, flags="PA") / ch,
        IP(src="198.51.100.7", dst="10.0.0.5") / TCP(sport=8443, dport=51111, flags="PA") / sh,
    ]
    for i, p in enumerate(packets):
        p.time = 1_700_000_000 + i
    path = tmp_path / "tls8443.pcap"
    wrpcap(str(path), packets)

    result = Analyzer(path).run()
    assert len(result.tls_records) == 1
    t = result.tls_records[0]
    assert (t.sni, t.src_port, t.dst_port) == ("panel.example", 51111, 8443)
    assert t.negotiated_version == "TLS 1.3"
    assert t.ja3s == "771,4865,43"
    # TLS records on 8443 must not be reported as unexplained high entropy
    assert result.high_entropy_packet_count == 0


def test_scanner_with_higher_ip_keeps_source_side(tmp_path):
    """Regression: the scanner's IP sorts after its targets' IPs. Flows must
    still be attributed to the scanner, so the port-scan heuristic fires."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.utils import wrpcap

    from wirescope.analyzer import Analyzer
    from wirescope.detection.heuristics import run_heuristics

    pkts = []
    for i, port in enumerate(range(1, 41)):
        syn = Ether() / IP(src="10.99.0.5", dst="10.1.0.1") / TCP(sport=50000, dport=port, flags="S")
        rst = Ether() / IP(src="10.1.0.1", dst="10.99.0.5") / TCP(sport=port, dport=50000, flags="RA")
        syn.time = 1000 + i
        rst.time = 1000 + i + 0.001
        pkts += [syn, rst]
    path = tmp_path / "scan.pcap"
    wrpcap(str(path), pkts)
    result = Analyzer(path).run()
    assert all(c.src_ip == "10.99.0.5" for c in result.conversations.values())
    assert len(result.conversations) == 40  # replies folded into the same flows
    scan = [f for f in run_heuristics(result) if f.title == "Host contacted many distinct destination ports"]
    assert scan and scan[0].host == "10.99.0.5"
