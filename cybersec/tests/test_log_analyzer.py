import os
import tracemalloc

import pytest
from cybersec.infrastructure.tools.log_analyzer import LogAnalyzerTool
from cybersec.domain.tools import ToolResult

AUTH_LOG = "\n".join(
    f"Jun  9 10:01:{i:02d} srv sshd[1]: Failed password for root from 10.10.10.10 port 22 ssh2"
    for i in range(12)
)
NGINX_LOG = (
    '1.1.1.1 - - [09/Jun/2026:10:00:00 +0000] "GET /api HTTP/1.1" 500 512\n'
    '1.1.1.1 - - [09/Jun/2026:10:00:01 +0000] "GET /ok HTTP/1.1" 200 1024\n'
)

def test_name():
    assert LogAnalyzerTool().name == "analyze_logs"

def test_returns_tool_result():
    assert isinstance(LogAnalyzerTool().execute(log_files=[]), ToolResult)

def test_empty_log_files_is_error():
    r = LogAnalyzerTool().execute(log_files=[])
    assert r.success is False

def test_missing_file_is_error():
    r = LogAnalyzerTool().execute(log_files=["/no/existe.log"])
    assert r.success is False

def test_detects_brute_force(tmp_path):
    f = tmp_path / "auth.log"
    f.write_text(AUTH_LOG)
    r = LogAnalyzerTool().execute(log_files=[str(f)])
    assert r.success is True
    assert "10.10.10.10" in r.content
    assert r.metadata["brute_force_ips"] == ["10.10.10.10"]

def test_detects_5xx(tmp_path):
    f = tmp_path / "nginx.log"
    f.write_text(NGINX_LOG)
    r = LogAnalyzerTool().execute(log_files=[str(f)])
    assert r.success is True
    assert "500" in r.content


def _peak_memory(path):
    tracemalloc.start()
    try:
        result = LogAnalyzerTool().execute(log_files=[str(path)])
        return result, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def test_memory_does_not_grow_with_the_log_size(tmp_path):
    f = tmp_path / "nginx.log"
    f.write_text('1.1.1.1 - - [09/Jun/2026] "GET /api HTTP/1.1" 500 512\n' * 60_000)
    r, peak = _peak_memory(f)
    assert r.metadata["lines_processed"] == r.metadata["errors_5xx_count"] == 60_000
    assert r.content.count("Error HTTP 5xx") == 10
    assert peak < 500_000


def test_a_huge_line_does_not_fill_memory_nor_hide_later_events(tmp_path):
    f = tmp_path / "auth.log"
    f.write_text("x" * 3_000_000 + "\n" + AUTH_LOG)
    r, peak = _peak_memory(f)
    assert r.metadata["brute_force_ips"] == ["10.10.10.10"]
    assert r.metadata["lines_processed"] == 13
    assert peak < 500_000


def test_only_regular_files_are_opened(tmp_path):
    fifo = tmp_path / "fifo.log"
    os.mkfifo(fifo)  # abrirla bloquearía el proceso
    good = tmp_path / "auth.log"
    good.write_text(AUTH_LOG)
    assert LogAnalyzerTool().execute(log_files=[str(fifo), "/dev/zero"]).success is False
    r = LogAnalyzerTool().execute(log_files=[str(fifo), str(good)])
    assert r.metadata["brute_force_ips"] == ["10.10.10.10"]
    assert str(fifo) in r.content


def test_many_attacking_ips_are_bounded_and_the_limit_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr("cybersec.infrastructure.tools.log_analyzer.MAX_IPS", 100, raising=False)
    f = tmp_path / "auth.log"
    f.write_text(AUTH_LOG.replace("10.10.10.10", "9.9.9.9") + "\n" + "\n".join(
        f"sshd[1]: Failed password for root from 10.0.{i // 250}.{i % 250} port 22" for i in range(500)))
    r = LogAnalyzerTool().execute(log_files=[str(f)])
    assert r.metadata["brute_force_ips"] == ["9.9.9.9"]
    assert "Brute force SSH desde 9.9.9.9" in r.content
    assert "80 IP más" in r.content
    assert "401 intentos" in r.content
    assert len(r.content.splitlines()) < 30


@pytest.mark.skipif(os.geteuid() == 0, reason="root lee cualquier archivo")
def test_unreadable_log_is_never_reported_as_clean(tmp_path):
    locked = tmp_path / "auth.log"
    locked.write_text(AUTH_LOG)
    locked.chmod(0)
    r = LogAnalyzerTool().execute(log_files=[str(locked)])
    assert r.success is False and "Sin anomalías" not in r.content

    ok = tmp_path / "ok.log"
    ok.write_text("nada\n")
    r = LogAnalyzerTool().execute(log_files=[str(locked), str(ok)])
    assert r.success is True
    assert str(locked) in r.content and "Sin anomalías" not in r.content
