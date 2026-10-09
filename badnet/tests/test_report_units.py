"""Report-layer unit tests: the digest (hosts, queries, ranking) and the
greppable ``report.txt`` renderer.

These run without tshark and without the pipeline, so they pin the exact
record shapes an investigator greps for and the aggregation maths behind the
tables in ``report.html``.
"""

from __future__ import annotations

from badnet.reporting.digest import (
    compute_sections,
    host_inventory,
    http_tables,
    rank_findings,
    severity_counts,
)
from badnet.reporting.html import ReportData, render
from badnet.reporting.text import render_text

CONNECTIONS = [
    {
        "a_ip": "10.0.0.5",
        "b_ip": "93.184.216.34",
        "client_ip": "10.0.0.5",
        "server_ip": "93.184.216.34",
        "server_port": 443,
        "service": "tls",
        "proto": "TCP",
        "packets": 10,
        "bytes": 1000,
        "a_to_b_bytes": 400,
        "a_to_b_packets": 4,
        "first_seen": 100.0,
        "last_seen": 200.0,
    },
    {
        "a_ip": "10.0.0.5",
        "b_ip": "10.0.0.1",
        "client_ip": "10.0.0.5",
        "server_ip": "10.0.0.1",
        "server_port": 53,
        "service": "dns",
        "proto": "UDP",
        "packets": 6,
        "bytes": 300,
        "a_to_b_bytes": 100,
        "a_to_b_packets": 2,
        "first_seen": 150.0,
        "last_seen": 160.0,
    },
]

EXCHANGES = [
    {
        "stream_id": 0,
        "request": {
            "method": "GET",
            "host": "shop.lab",
            "path": "/search",
            "query_string": "q=stolen+key&page=2&ref=home",
            "src": "10.0.0.5",
            "dst": "93.184.216.34",
        },
        "response": {"status_code": 200},
    },
    {
        "stream_id": 1,
        "request": {
            "method": "POST",
            "host": "shop.lab",
            "path": "/items",
            "query_string": "id=9",
            "content_type": "application/x-www-form-urlencoded",
            "body_preview": "searchTerm=encrypted&page=1",
            "src": "10.0.0.5",
            "dst": "93.184.216.34",
        },
        "response": {"status_code": 403},
    },
]

FINDINGS = [
    {
        "title": "trivia",
        "category": "anomaly",
        "severity": "low",
        "confidence": "low",
        "explanation": "e",
        "evidence": "v",
        "source": "s",
        "detector": "d",
    },
    {
        "title": "ransomware-note",
        "category": "ransomware",
        "severity": "high",
        "confidence": "high",
        "explanation": "e",
        "evidence": "Your files have been encrypted",
        "source": "s",
        "detector": "d",
    },
    {
        "title": "password",
        "category": "credential",
        "severity": "medium",
        "confidence": "high",
        "explanation": "e",
        "evidence": "pass=...",
        "source": "s",
        "detector": "d",
    },
]


# ------------------------------------------------------------------- digest


def test_host_inventory_aggregates_bytes_roles_and_services() -> None:
    hosts = host_inventory(CONNECTIONS)

    by_ip = {h["ip"]: h for h in hosts}
    client = by_ip["10.0.0.5"]
    assert client["role"] == "client"
    assert client["conversations"] == 2
    assert client["sent_bytes"] == 400 + 100  # a_to_b of both rows
    assert client["recv_bytes"] == 600 + 200
    assert client["bytes"] == 1300
    assert client["packets"] == 16
    assert set(client["services"]) == {"tls", "dns"}
    assert client["dest_ports"] == [443, 53]
    assert client["first_seen"] == 100.0
    assert client["last_seen"] == 200.0

    server = by_ip["93.184.216.34"]
    assert server["role"] == "server"
    assert server["scope"] == "public"
    assert server["bytes"] == 1000  # sent + received = the whole conversation
    assert (server["sent_bytes"], server["recv_bytes"]) == (600, 400)
    assert by_ip["10.0.0.1"]["scope"] == "private"

    # Busiest first, deterministic ties broken by ip.
    assert [h["ip"] for h in hosts] == ["10.0.0.5", "93.184.216.34", "10.0.0.1"]


def test_host_inventory_classifies_special_addresses() -> None:
    rows = {
        h["ip"]: h["scope"]
        for h in host_inventory(
            [
                {
                    "a_ip": ip,
                    "b_ip": "10.0.0.1",
                    "client_ip": ip,
                    "server_ip": "10.0.0.1",
                    "packets": 1,
                    "bytes": 10,
                    "a_to_b_bytes": 5,
                    "a_to_b_packets": 1,
                }
                for ip in ("127.0.0.1", "255.255.255.255", "0.0.0.0", "not-an-ip")
            ]
        )
    }
    assert rows["127.0.0.1"] == "loopback"
    assert rows["255.255.255.255"] == "broadcast"
    assert rows["0.0.0.0"] == "unspecified"
    assert rows["not-an-ip"] == "unknown"


def test_host_inventory_honours_top_n() -> None:
    assert len(host_inventory(CONNECTIONS, top_n=1)) == 1


def test_http_tables_extracts_search_queries_from_query_and_body() -> None:
    tables = http_tables(EXCHANGES)

    assert tables["http_stats"]["requests"] == 2
    assert tables["http_stats"]["methods"] == {"GET": 1, "POST": 1}
    assert tables["http_stats"]["statuses"] == {"200": 1, "403": 1}

    values = {(q["kind"], q["parameter"], q["value"]) for q in tables["search_queries"]}
    assert ("query", "q", "stolen key") in values  # urldecoded, + -> space
    assert (
        "body",
        "searchTerm",
        "encrypted",
    ) in values  # match is case-insensitive, name keeps case
    # Non-search parameters never become "search queries".
    assert not any(q["parameter"] in {"page", "ref", "id"} for q in tables["search_queries"])

    rows = tables["http_requests"]
    assert rows[0]["host"] == "shop.lab"
    assert rows[0]["status"] == 200
    assert rows[1]["status"] == 403


def test_http_tables_survives_malformed_rows() -> None:
    tables = http_tables([None, 42, {"request": "nope"}, {"request": {"method": "GET"}}])
    assert tables["http_stats"]["requests"] == 1
    assert tables["search_queries"] == []


def test_rank_findings_puts_flags_first_and_orders_severity() -> None:
    ranked = [f["title"] for f in rank_findings(FINDINGS)]
    assert ranked == ["ransomware-note", "password", "trivia"]


def test_severity_counts_include_every_bucket_in_order() -> None:
    counts = severity_counts(FINDINGS)
    assert list(counts) == ["high", "medium", "low", "info"]
    assert counts == {"high": 1, "medium": 1, "low": 1, "info": 0}


def test_compute_sections_wires_everything_together() -> None:
    sections = compute_sections(
        connections=CONNECTIONS, exchanges=EXCHANGES, findings=FINDINGS, top_n=2
    )
    assert len(sections.hosts) == 2  # top_n caps the inventory
    assert sections.findings[0]["title"] == "ransomware-note"
    assert sections.severity_counts["high"] == 1
    assert sections.http_stats["requests"] == 2
    assert sections.search_queries


# ---------------------------------------------------------------- report.txt


def _full_data() -> ReportData:
    sections = compute_sections(connections=CONNECTIONS, exchanges=EXCHANGES, findings=FINDINGS)
    return ReportData(
        case_name="unit-case",
        generated="2026-01-01T00:00:00Z",
        status="complete",
        input_path="capture.pcap",
        input_size=1024,
        input_format="pcap",
        input_sha256="ab" * 32,
        facts=[("packets", 42), ("hosts", 3)],
        hosts=sections.hosts,
        http_requests=sections.http_requests,
        search_queries=sections.search_queries,
        http_stats=sections.http_stats,
        severity_counts=sections.severity_counts,
        findings=sections.findings,
        streams=[
            {
                "stream_id": 0,
                "proto": "TCP",
                "client": "10.0.0.5:1234",
                "server": "93.184.216.34:443",
                "app_protocol": "tls",
                "packets": 10,
                "bytes": 1000,
            }
        ],
        artifacts=[{"name": "a.zip", "detected_type": "Zip archive", "size": 10, "method": "x"}],
    )


def test_render_text_is_greppable_record_per_line() -> None:
    out = render_text(_full_data())

    assert out.startswith("=" * 80)
    assert "case: unit-case" in out
    hosts = [ln for ln in out.splitlines() if ln.startswith("HOST ")]
    assert len(hosts) == 3
    assert any("ip=10.0.0.5" in ln and "role=client" in ln for ln in hosts)
    assert sum(ln.startswith("FINDING ") for ln in out.splitlines()) == 3
    assert any(ln.startswith("QUERY ") and 'value="stolen key"' in ln for ln in out.splitlines())
    assert any(ln.startswith("HTTP ") and "host=shop.lab" in ln for ln in out.splitlines())
    assert any(ln.startswith("STREAM ") and "app=tls" in ln for ln in out.splitlines())
    assert any(ln.startswith("FILE ") for ln in out.splitlines())
    # Sections are delimited for `grep -A`.
    assert "=== FINDINGS ===" in out
    assert "=== HOSTS ===" in out
    assert "=== SEARCH QUERIES ===" in out
    # Ranked: the flag finding line precedes the trivia finding line.
    finding_lines = [ln for ln in out.splitlines() if ln.startswith("FINDING ")]
    titles = [
        next(part for part in ln.split() if part.startswith("title=")) for ln in finding_lines
    ]
    assert titles.index("title=ransomware-note") < titles.index("title=trivia")


def test_render_text_quotes_values_containing_spaces() -> None:
    data = _full_data()
    data.findings = [
        {
            "title": "ransom note found here",
            "severity": "high",
            "category": "ransomware",
            "confidence": "high",
            "explanation": "multi\nline",
            "evidence": "AKIAIOSFODNN7EXAMPLE",
            "source": "stream <0>",
        }
    ]
    out = render_text(data)
    finding = next(ln for ln in out.splitlines() if ln.startswith("FINDING "))
    assert 'title="ransom note found here"' in finding
    # Evidence/explanation are flattened to their single record line, never newlines.
    assert any(ln.startswith("  evidence : AKIAIOSFODNN7EXAMPLE") for ln in out.splitlines())
    why = next(ln for ln in out.splitlines() if ln.startswith("  why"))
    assert why.rstrip().endswith("multi line")


def test_render_text_empty_report_pins_its_placeholders() -> None:
    out = render_text(ReportData(case_name="empty", generated="now", status="incomplete"))

    assert "(no IP addresses recorded)" in out
    assert "(no protocol statistics recorded)" in out
    assert "(no search-box parameters seen)" in out
    assert "(no indicators matched)" in out
    assert "(no files were recovered)" in out
    assert out.rstrip().endswith("=" * 80)


def test_render_text_strips_control_characters_from_hostile_values() -> None:
    data = ReportData(case_name="x", generated="now")
    data.hosts = [
        {"ip": "1.2.3.4", "scope": "public", "role": "client", "services": ["a\nb"], "bytes": 1}
    ]
    out = render_text(data)
    host_line = next(ln for ln in out.splitlines() if ln.startswith("HOST "))
    assert "\n" not in host_line
    assert "\x00" not in out


# ---------------------------------------------------------------- HTML extras


def test_html_renders_hosts_and_search_queries_with_escaping() -> None:
    data = _full_data()
    data.hosts = [
        {
            "ip": "10.0.0.5",
            "scope": "private",
            "role": "client",
            "packets": 16,
            "bytes": 1300,
            "sent_bytes": 500,
            "recv_bytes": 800,
            "conversations": 2,
            "services": ["<img src=x onerror=alert(1)>"],
            "peers": [{"ip": "10.0.0.1", "bytes": 300}],
            "dest_ports": [53],
        }
    ]
    data.search_queries = [
        {
            "kind": "query",
            "parameter": "q",
            "value": "<script>evil()</script>",
            "host": "shop.lab",
            "method": "GET",
            "path": "/search",
            "stream_id": 0,
        }
    ]
    out = render(data)

    assert "<script" not in out.lower()
    assert "&lt;script&gt;evil()&lt;/script&gt;" in out
    assert "&lt;img src=x onerror=alert(1)&gt;" in out
    assert "10.0.0.5" in out
    assert "shop.lab" in out  # request table survives the hostile overrides above
