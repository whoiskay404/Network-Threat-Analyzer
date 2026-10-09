"""Tests for the ``trace`` command and its display-filter builder.

The filter builder is pure and is pinned directly, because getting it wrong is
not a cosmetic matter: tshark treats a quoted address as a string and refuses to
convert it to an address, which fails the entire invocation.  The integration
tests drive the real CLI over the deterministic synthetic capture, so they are
gated on tshark like the rest of the suite.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from badnet.cli import app
from badnet.commands.trace import _build_filter
from badnet.errors import UsageError
from badnet.integrations.system_tools import detect_all

requires_tshark = pytest.mark.skipif(
    not detect_all().tshark.found, reason="tshark is not installed"
)

runner = CliRunner()

#: Addresses used by the deterministic sample capture.
CLIENT_IP = "10.10.10.50"


# ------------------------------------------------------------------- filter


def test_build_filter_empty_is_empty() -> None:
    assert _build_filter(stream_id=None, host=None, port=None, protocol=None) == ""


def test_build_filter_ipv4_host_is_unquoted() -> None:
    """No quotes: tshark refuses ``ip.addr == "1.2.3.4"``."""
    assert (
        _build_filter(stream_id=None, host="10.0.0.1", port=None, protocol=None)
        == "ip.addr == 10.0.0.1"
    )


def test_build_filter_ipv6_host_uses_the_ipv6_field() -> None:
    assert (
        _build_filter(stream_id=None, host="2001:db8::1", port=None, protocol=None)
        == "ipv6.addr == 2001:db8::1"
    )


def test_build_filter_combines_every_clause() -> None:
    got = _build_filter(stream_id=3, host="10.0.0.1", port=443, protocol="tcp")
    assert got == (
        "tcp.stream == 3 && ip.addr == 10.0.0.1 && (tcp.port == 443 || udp.port == 443) && tcp"
    )


def test_build_filter_rejects_a_hostname() -> None:
    with pytest.raises(UsageError):
        _build_filter(stream_id=None, host="example.com", port=None, protocol=None)


def test_cli_rejects_a_hostname(committed_sample: Path) -> None:
    result = runner.invoke(app, ["trace", str(committed_sample), "--host", "example.com"])
    assert result.exit_code == 2
    assert "IPv4 or IPv6" in result.output


# --------------------------------------------------------------- integration


@requires_tshark
def test_trace_lists_packets(committed_sample: Path) -> None:
    result = runner.invoke(app, ["trace", str(committed_sample), "--json"])
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["total"] >= 1
    assert payload["shown"] >= 1
    assert payload["packets"][0]["number"]


@requires_tshark
def test_trace_host_filter_runs_and_matches(committed_sample: Path) -> None:
    """The regression this file exists for: a quoted address used to fail."""
    result = runner.invoke(app, ["trace", str(committed_sample), "--host", CLIENT_IP, "--json"])
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["total"] >= 1
    assert all(
        CLIENT_IP in p["source"] or CLIENT_IP in p["destination"] for p in payload["packets"]
    )


@requires_tshark
def test_trace_rejects_unknown_protocol(committed_sample: Path) -> None:
    result = runner.invoke(app, ["trace", str(committed_sample), "--proto", "smtp"])
    assert result.exit_code == 2


@requires_tshark
def test_trace_follow_stream_returns_text(committed_sample: Path) -> None:
    result = runner.invoke(
        app, ["trace", str(committed_sample), "--stream", "0", "--follow", "--json"]
    )
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["stream_id"] == 0
    assert "HTTP" in payload["follow"] or "GET" in payload["follow"]


@requires_tshark
def test_trace_follow_needs_a_stream(committed_sample: Path) -> None:
    result = runner.invoke(app, ["trace", str(committed_sample), "--follow"])
    assert result.exit_code == 2
