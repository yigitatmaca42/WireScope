from __future__ import annotations

import json

from typer.testing import CliRunner

from wirescope.cli import app

runner = CliRunner()


def test_cli_runs_default_analysis(sample_pcap_path):
    result = runner.invoke(app, [str(sample_pcap_path)])
    assert result.exit_code == 0
    assert "WireScope" in result.stdout
    assert "Capture Summary" in result.stdout


def test_cli_missing_file_gives_clean_error_not_traceback():
    result = runner.invoke(app, ["/no/such/file.pcap"])
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    assert "Error" in result.output


def test_cli_unsupported_extension_gives_clean_error(tmp_path):
    bad = tmp_path / "not_a_pcap.txt"
    bad.write_text("hello")
    result = runner.invoke(app, [str(bad)])
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    assert "Unsupported" in result.output


def test_cli_empty_capture_gives_clean_error(empty_pcap_path):
    result = runner.invoke(app, [str(empty_pcap_path)])
    assert result.exit_code == 1
    assert "Traceback" not in result.output


def test_cli_json_export_writes_valid_json(sample_pcap_path, tmp_path):
    out_path = tmp_path / "out.json"
    result = runner.invoke(app, [str(sample_pcap_path), "--json", str(out_path), "--quiet"])
    assert result.exit_code == 0
    assert out_path.exists()
    data = json.loads(out_path.read_text())
    assert data["capture"]["total_packets"] == 7


def test_cli_dns_flag_shows_dns_table(sample_pcap_path):
    result = runner.invoke(app, [str(sample_pcap_path), "--dns"])
    assert result.exit_code == 0
    assert "example.com" in result.stdout


def test_cli_ip_filter_reduces_output(sample_pcap_path, tmp_path):
    out_path = tmp_path / "out.json"
    result = runner.invoke(
        app, [str(sample_pcap_path), "--ip", "10.0.0.1", "--json", str(out_path), "--quiet"]
    )
    assert result.exit_code == 0
    data = json.loads(out_path.read_text())
    assert data["capture"]["total_packets"] == 2


def test_cli_verbose_debug_shows_traceback_on_error():
    result = runner.invoke(app, ["/no/such/file.pcap", "-vv"])
    assert result.exit_code == 1
    assert "Traceback" in result.output


def test_cli_unexpected_internal_error_gives_clean_message_and_exit_code_2(sample_pcap_path, monkeypatch):
    """A bug in a layer with no dedicated error handling (heuristics, here)
    must still produce a clean CLI error and a distinct exit code from the
    "bad input" exits above - never a raw traceback by default."""
    import wirescope.cli as cli_module

    def boom(_result):
        raise RuntimeError("simulated unexpected bug")

    monkeypatch.setattr(cli_module, "run_heuristics", boom)
    result = runner.invoke(app, [str(sample_pcap_path)])
    assert result.exit_code == 2
    assert "Traceback" not in result.output
    assert "Error" in result.output


def test_cli_unexpected_internal_error_shows_traceback_in_debug_mode(sample_pcap_path, monkeypatch):
    import wirescope.cli as cli_module

    def boom(_result):
        raise RuntimeError("simulated unexpected bug")

    monkeypatch.setattr(cli_module, "run_heuristics", boom)
    result = runner.invoke(app, [str(sample_pcap_path), "-vv"])
    assert result.exit_code == 2
    assert "Traceback" in result.output


def test_cli_ctrl_c_gives_clean_interrupted_message_not_traceback(sample_pcap_path, monkeypatch):
    """Simulates Ctrl+C arriving mid-run (here: during heuristics) - the CLI
    must print a short, clean message and exit non-zero, not dump Python's
    default KeyboardInterrupt traceback."""
    import wirescope.cli as cli_module

    def interrupted(_result):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli_module, "run_heuristics", interrupted)
    result = runner.invoke(app, [str(sample_pcap_path)])
    assert result.exit_code == 130
    assert "Traceback" not in result.output
    assert "interrupted" in result.output.lower()


def test_cli_ioc_flag_reports_match_and_warns_on_malformed_lines(sample_pcap_path, tmp_path):
    ioc_file = tmp_path / "iocs.txt"
    ioc_file.write_text("example.com\nnot a domain!!\n")
    result = runner.invoke(app, [str(sample_pcap_path), "--ioc", str(ioc_file), "--findings"])
    assert result.exit_code == 0
    assert "IOC match" in result.output
    assert "Warning" in result.output
    assert "not a domain!!" in result.output


def test_ioc_findings_are_sorted_with_the_rest(tmp_path):
    import json
    from pathlib import Path

    from typer.testing import CliRunner

    from wirescope.cli import app

    sample = Path(__file__).resolve().parent.parent / "examples"
    out = tmp_path / "r.json"
    res = CliRunner().invoke(app, [str(sample / "sample_capture.pcap"), "--ioc", str(sample / "sample_iocs.txt"), "--json", str(out)])
    assert res.exit_code == 0, res.output
    severities = [f["severity"] for f in json.loads(out.read_text())["findings"]]
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    assert severities == sorted(severities, key=order.get)
    assert severities[0] == "HIGH"


def _cred_pcap(tmp_path):
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw
    from scapy.utils import wrpcap

    pkts = [
        Ether() / IP(src="10.0.0.5", dst="10.0.0.21") / TCP(sport=40001, dport=21, flags="PA") / Raw(b"USER admin\r\n"),
        Ether() / IP(src="10.0.0.5", dst="10.0.0.21") / TCP(sport=40001, dport=21, flags="PA") / Raw(b"PASS Winter2026!\r\n"),
    ]
    for i, p in enumerate(pkts):
        p.time = 100 + i
    path = tmp_path / "ftp.pcap"
    wrpcap(str(path), pkts)
    return path


def test_cli_credentials_masked_by_default(tmp_path):
    path = _cred_pcap(tmp_path)
    out = tmp_path / "r.json"
    res = runner.invoke(app, [str(path), "--credentials", "--findings", "--json", str(out)])
    assert res.exit_code == 0, res.output
    assert "Winter2026!" not in res.stdout and "W*********!" in res.stdout
    assert "Hosts to review first" in res.stdout
    data = json.loads(out.read_text())
    assert data["credentials"][0]["secret"] == "W*********!" and data["credentials"][0]["masked"] is True
    assert "Winter2026!" not in out.read_text()
    assert data["host_triage"][0]["ip"] == "10.0.0.5"
    assert data["findings"][0]["mitre_attack"] == ["T1552", "T1040"]


def test_cli_reveal_credentials(tmp_path):
    path = _cred_pcap(tmp_path)
    html = tmp_path / "r.html"
    res = runner.invoke(app, [str(path), "--credentials", "--reveal-credentials", "--html", str(html)])
    assert res.exit_code == 0, res.output
    assert "Winter2026!" in res.stdout
    assert "Winter2026!" in html.read_text() and "--reveal-credentials - handle this file as sensitive" in html.read_text()
