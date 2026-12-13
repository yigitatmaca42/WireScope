from __future__ import annotations

from wirescope.detection.ioc import IocSet, load_iocs, match_iocs
from wirescope.models import AnalysisResult, CaptureInfo, DnsRecord, HostStats


def _empty_result() -> AnalysisResult:
    return AnalysisResult(
        capture=CaptureInfo(file_name="x", file_size_bytes=0, capture_start=0.0, capture_end=1.0)
    )


def test_load_iocs_splits_ips_and_domains(tmp_path):
    ioc_file = tmp_path / "iocs.txt"
    ioc_file.write_text("# comment\n1.2.3.4\nevil.example.com\n\n8.8.8.8\n")
    iocs = load_iocs(ioc_file)
    assert iocs.ips == {"1.2.3.4", "8.8.8.8"}
    assert iocs.domains == {"evil.example.com"}


def test_load_iocs_normalizes_domain_case_and_trailing_dot(tmp_path):
    ioc_file = tmp_path / "iocs.txt"
    ioc_file.write_text("Evil.Example.com.\n")
    iocs = load_iocs(ioc_file)
    assert iocs.domains == {"evil.example.com"}


def test_match_iocs_ip_hit():
    result = _empty_result()
    result.hosts["6.6.6.6"] = HostStats(ip="6.6.6.6")
    from wirescope.detection.ioc import IocSet

    iocs = IocSet(ips={"6.6.6.6"})
    findings = match_iocs(result, iocs)
    assert len(findings) == 1
    assert findings[0].severity.value == "HIGH"
    assert findings[0].host == "6.6.6.6"


def test_match_iocs_domain_hit():
    result = _empty_result()
    result.dns_records.append(
        DnsRecord(query_name="evil.example.com", query_type="A", source="10.0.0.5", destination="b", timestamp=1.0)
    )
    from wirescope.detection.ioc import IocSet

    iocs = IocSet(domains={"evil.example.com"})
    findings = match_iocs(result, iocs)
    assert len(findings) == 1
    assert findings[0].host == "10.0.0.5"


def test_match_iocs_no_hit_returns_empty():
    result = _empty_result()
    result.hosts["1.1.1.1"] = HostStats(ip="1.1.1.1")
    from wirescope.detection.ioc import IocSet

    iocs = IocSet(ips={"9.9.9.9"})
    assert match_iocs(result, iocs) == []


def test_load_iocs_accepts_ipv6(tmp_path):
    ioc_file = tmp_path / "iocs.txt"
    ioc_file.write_text("2001:db8::1\n")
    iocs = load_iocs(ioc_file)
    assert iocs.ips == {"2001:db8::1"}


def test_load_iocs_flags_malformed_lines_instead_of_treating_them_as_domains(tmp_path):
    ioc_file = tmp_path / "iocs.txt"
    ioc_file.write_text("good.example.com\nnot a domain!!\n***\n1.2.3.4\n")
    iocs = load_iocs(ioc_file)
    assert iocs.domains == {"good.example.com"}
    assert iocs.ips == {"1.2.3.4"}
    malformed_texts = {text for _, text in iocs.malformed_lines}
    assert "not a domain!!" in malformed_texts
    assert "***" in malformed_texts


def test_domain_ioc_matches_are_suffix_based():
    """An IOC entry of example.com must match a subdomain query
    (sub.example.com) but not an unrelated domain that merely contains the
    same substring (notexample.com)."""
    result = _empty_result()
    result.dns_records.append(
        DnsRecord(query_name="sub.example.com", query_type="A", source="10.0.0.5", destination="b", timestamp=1.0)
    )
    result.dns_records.append(
        DnsRecord(query_name="notexample.com", query_type="A", source="10.0.0.6", destination="b", timestamp=1.0)
    )
    iocs = IocSet(domains={"example.com"})
    findings = match_iocs(result, iocs)
    assert len(findings) == 1
    assert findings[0].host == "10.0.0.5"


def test_ja3_hashes_are_loaded_and_matched(tmp_path):
    from wirescope.detection.ioc import load_iocs, match_iocs
    from wirescope.models import AnalysisResult, CaptureInfo, TlsInfo

    ioc_file = tmp_path / "iocs.txt"
    ioc_file.write_text(
        "# fingerprints\n"
        "ADA70206E40642A3E4461F35503241D5\n"
        "ja3s:0123456789abcdef0123456789abcdef\n"
        "not-a-hash-zz\n",
        encoding="utf-8",
    )
    iocs = load_iocs(ioc_file)
    assert iocs.ja3_hashes == {"ada70206e40642a3e4461f35503241d5", "0123456789abcdef0123456789abcdef"}
    assert not iocs.is_empty

    result = AnalysisResult(capture=CaptureInfo(file_name="x", file_size_bytes=0, capture_start=None, capture_end=None))
    result.tls_records.append(TlsInfo(src_ip="10.0.0.5", dst_ip="1.2.3.4", timestamp=1.0, sni="bad.example",
                                      ja3_hash="ada70206e40642a3e4461f35503241d5",
                                      ja3s_hash="0123456789abcdef0123456789abcdef"))
    titles = sorted(f.title for f in match_iocs(result, iocs))
    assert titles == ["IOC match: known JA3 fingerprint observed", "IOC match: known JA3S fingerprint observed"]


def test_domain_ioc_matches_are_grouped_per_host_and_entry():
    from wirescope.detection.ioc import IocSet, match_iocs
    from wirescope.models import AnalysisResult, CaptureInfo, DnsRecord

    result = AnalysisResult(capture=CaptureInfo(file_name="x", file_size_bytes=0, capture_start=None, capture_end=None))
    for i in range(50):
        result.dns_records.append(DnsRecord(query_name=f"chunk{i}.evil.test", query_type="TXT",
                                            source="10.0.0.5", destination="10.0.0.1", timestamp=float(i)))
        # responses must not double-count
        result.dns_records.append(DnsRecord(query_name=f"chunk{i}.evil.test", query_type="TXT",
                                            source="10.0.0.1", destination="10.0.0.5", timestamp=float(i),
                                            is_response=True, response_code="NOERROR"))
    result.dns_records.append(DnsRecord(query_name="evil.test", query_type="A",
                                        source="10.0.0.9", destination="10.0.0.1", timestamp=99.0))
    findings = match_iocs(result, IocSet(domains={"evil.test"}))
    assert len(findings) == 2
    by_host = {f.host: f for f in findings}
    assert "50 names under 'evil.test'" in by_host["10.0.0.5"].evidence
    assert "(50 queries)" in by_host["10.0.0.5"].evidence
    assert by_host["10.0.0.5"].timestamp == 0.0
    assert "Domain 'evil.test' queried by 10.0.0.9" in by_host["10.0.0.9"].evidence
