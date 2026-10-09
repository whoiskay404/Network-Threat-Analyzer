"""Greppable plain-text report (``report.txt``).

The same :class:`~badnet.reporting.html.ReportData` the HTML report gets, but
rendered for the shell: every record starts with a keyword, every field is
``key=value`` with quotes around values that contain spaces, and sections are
delimited by ``=== NAME ===`` lines.  That shape is deliberate:

* ``grep '^FINDING' report.txt`` lists every finding on one line each;
* ``grep '^QUERY' report.txt`` lists every search-box term;
* ``grep '^HOST' report.txt`` lists every IP;
* ``grep -A2 '=== FINDINGS ===' report.txt`` opens a whole section.

Every value is still untrusted capture content, but this file is plain text -
it carries no markup and no control characters are emitted raw.
"""

from __future__ import annotations

from typing import Any, cast

from badnet.reporting.html import ReportData
from badnet.utils.filesystem import human_size

_SECTION = "=" * 80


def _to_int(value: object) -> int:
    try:
        return int(cast(Any, value))
    except (TypeError, ValueError):
        return 0


def _val(value: object) -> str:
    """Render a value for a key=value record, quoting when necessary.

    Embedded double quotes become single quotes so the record stays one
    greppable line with unambiguous field boundaries.
    """
    text = "" if value is None else str(value)
    text = text.replace("\n", " ").replace("\r", " ").replace("\t", " ").replace('"', "'")
    if not text:
        return '""'
    if any(ch.isspace() for ch in text):
        return f'"{text}"'
    return text


def _kv(key: str, value: object) -> str:
    return f"{key}={_val(value)}"


def _section(title: str, lines: list[str], *, empty: str = "none") -> list[str]:
    out = [f"=== {title} ==="]
    out.extend(lines if lines else [f"  ({empty})"])
    out.append("")
    return out


def _services(value: object) -> str:
    if isinstance(value, (list, tuple)):
        return ",".join(str(v) for v in value) or "-"
    return str(value or "-")


def _flat(value: object, limit: int = 400) -> str:
    """Collapse a value to one physical line so a record stays greppable."""
    text = " ".join(str(value if value is not None else "").split())
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    return text or "-"


def render_text(data: ReportData) -> str:
    """Render *data* as the greppable ``report.txt`` document."""
    lines: list[str] = [
        _SECTION,
        f"BADNET report - case: {data.case_name}  status: {data.status}",
        f"generated : {data.generated}",
        f"capture   : {data.input_path}  ({human_size(data.input_size)}, {data.input_format})",
        f"sha256    : {data.input_sha256 or 'unavailable'}",
        _SECTION,
        "",
        "Every record below starts with a keyword - grep for it:",
        "  HOST / PROTO / TALKER / HTTP / QUERY / FINDING / STREAM / FILE / HIT",
        "examples:",
        "  grep '^HOST' report.txt         # every IP and what it did",
        "  grep '^QUERY' report.txt        # search terms sent over HTTP",
        "  grep '^FINDING' report.txt      # one line per finding",
        "  grep -A3 '=== FINDINGS ===' report.txt",
        "",
    ]

    lines.extend(_section("SUMMARY", [f"{k:<20} {v}" for k, v in data.facts]))

    if data.warnings or data.degraded:
        warn = [f"  warning  : {w}" for w in data.warnings]
        warn += [f"  degraded : {d}" for d in data.degraded]
        lines.extend(_section("WARNINGS", warn))

    host_lines = []
    for h in data.hosts[: data.top_n] if data.top_n > 0 else data.hosts:
        peers = h.get("peers") or []
        top_peer = peers[0].get("ip", "-") if peers else "-"
        host_lines.append(
            "HOST "
            + " ".join(
                (
                    _kv("ip", h.get("ip", "")),
                    _kv("scope", h.get("scope", "")),
                    _kv("role", h.get("role", "")),
                    _kv("packets", h.get("packets", 0)),
                    _kv("bytes", human_size(_to_int(h.get("bytes", 0)))),
                    _kv("sent", human_size(_to_int(h.get("sent_bytes", 0)))),
                    _kv("recv", human_size(_to_int(h.get("recv_bytes", 0)))),
                    _kv("convs", h.get("conversations", 0)),
                    _kv("services", _services(h.get("services"))),
                    _kv("peer", top_peer),
                )
            )
        )
    if data.top_n and len(data.hosts) > data.top_n:
        host_lines.append(f"  ... {len(data.hosts) - data.top_n} more host(s) not shown")
    lines.extend(_section("HOSTS", host_lines, empty="no IP addresses recorded"))

    # Protocol counters overlap (every TLS packet is also an IP packet), so the
    # percentage is relative to the busiest protocol, never of a total.
    busiest = max((_to_int(p.get("packets", 0)) for p in data.protocols), default=1) or 1
    proto_lines = [
        "PROTO "
        + " ".join(
            (
                _kv("name", p.get("name", "")),
                _kv("packets", p.get("packets", 0)),
                _kv("bytes", human_size(_to_int(p.get("bytes", 0)))),
                _kv("vs_busiest", f"{100 * _to_int(p.get('packets', 0)) / busiest:.0f}%"),
            )
        )
        for p in data.protocols
    ]
    lines.extend(_section("PROTOCOLS", proto_lines, empty="no protocol statistics recorded"))

    # The host inventory supersedes raw talker counts; this fallback only shows
    # when no connections were recorded at all.
    talker_lines = [
        "TALKER "
        + " ".join(
            (
                _kv("value", t.get("name", "")),
                _kv("packets", t.get("packets", 0)),
                _kv(
                    "bytes",
                    human_size(_to_int(t.get("bytes", 0))) if _to_int(t.get("bytes", 0)) else "-",
                ),
            )
        )
        for t in (data.talkers[: data.top_n] if data.top_n > 0 else data.talkers)
    ]
    if talker_lines and not data.hosts:
        lines.extend(_section("TOP TALKERS", talker_lines, empty="no endpoint statistics recorded"))

    stats = data.http_stats or {}
    http_lines = [
        "HTTP "
        + " ".join(
            (
                _kv("requests", stats.get("requests", 0)),
                _kv("responses", stats.get("responses", 0)),
                _kv("hosts", stats.get("unique_hosts", 0)),
                _kv("paths", stats.get("unique_paths", 0)),
            )
        )
    ]
    for method, count in (stats.get("methods") or {}).items():
        http_lines.append("HTTP_METHOD " + " ".join((_kv("method", method), _kv("count", count))))
    for status, count in (stats.get("statuses") or {}).items():
        http_lines.append("HTTP_STATUS " + " ".join((_kv("status", status), _kv("count", count))))
    for row in data.http_requests[: data.top_n] if data.top_n > 0 else data.http_requests:
        query = f"?{row['query']}" if row.get("query") else ""
        http_lines.append(
            "HTTP "
            + " ".join(
                (
                    _kv("method", row.get("method", "")),
                    _kv("host", row.get("host", "")),
                    _kv("path", f"{row.get('path', '')}{query}"),
                    _kv("status", row.get("status", "-") if row.get("status") is not None else "-"),
                    _kv("stream", row.get("stream_id", "-")),
                    _kv("src", row.get("src") or "-"),
                    _kv("dst", row.get("dst") or "-"),
                )
            )
        )
    lines.extend(_section("HTTP", http_lines, empty="no HTTP exchanges were parsed"))

    query_lines = [
        "QUERY "
        + " ".join(
            (
                _kv("kind", q.get("kind", "")),
                _kv("param", q.get("parameter", "")),
                _kv("value", q.get("value", "")),
                _kv("host", q.get("host", "")),
                _kv("method", q.get("method", "")),
                _kv("path", q.get("path", "")),
                _kv("stream", q.get("stream_id", "-")),
            )
        )
        for q in (data.search_queries[: data.top_n] if data.top_n > 0 else data.search_queries)
    ]
    lines.extend(_section("SEARCH QUERIES", query_lines, empty="no search-box parameters seen"))

    finding_lines = []
    shown = data.findings[: data.top_n] if data.top_n > 0 else data.findings
    for f in shown:
        head = "FINDING " + " ".join(
            (
                _kv("severity", f.get("severity", "")),
                _kv("category", f.get("category", "")),
                _kv("confidence", f.get("confidence", "")),
                _kv("title", f.get("title", "")),
                _kv("detector", f.get("detector", "")),
            )
        )
        finding_lines.append(head)
        if f.get("explanation"):
            finding_lines.append(f"  why      : {_flat(f['explanation'], 600)}")
        if f.get("evidence"):
            finding_lines.append(f"  evidence : {_flat(f['evidence'])}")
        if f.get("source"):
            finding_lines.append(f"  source   : {_flat(f['source'], 200)}")
    if data.top_n and len(data.findings) > data.top_n:
        finding_lines.append(f"  ... {len(data.findings) - data.top_n} more finding(s) not shown")
    counts = data.severity_counts or {}
    if counts:
        summary = ", ".join(f"{name}={count}" for name, count in counts.items() if count)
        finding_lines.insert(0, f"  totals   : {summary or 'none'}")
    lines.extend(_section("FINDINGS", finding_lines, empty="no indicators matched"))

    stream_lines = [
        "STREAM "
        + " ".join(
            (
                _kv("id", s.get("stream_id", "")),
                _kv("proto", s.get("proto", "")),
                _kv("client", s.get("client", "")),
                _kv("server", s.get("server", "")),
                _kv("app", s.get("app_protocol", "") or "-"),
                _kv("packets", s.get("packets", 0)),
                _kv("bytes", human_size(_to_int(s.get("bytes", 0)))),
            )
        )
        for s in (data.streams[: data.top_n] if data.top_n > 0 else data.streams)
    ]
    lines.extend(_section("STREAMS", stream_lines, empty="no TCP streams were reassembled"))

    file_lines = [
        "FILE "
        + " ".join(
            (
                _kv("name", a.get("name", "")),
                _kv("type", a.get("detected_type", "") or "-"),
                _kv("size", human_size(_to_int(a.get("size", 0)))),
                _kv("method", a.get("method", "")),
                _kv("sha256", a.get("sha256", "") or "-"),
            )
        )
        for a in (data.artifacts[: data.top_n] if data.top_n > 0 else data.artifacts)
    ]
    lines.extend(_section("FILES", file_lines, empty="no files were recovered"))

    hit_lines = [
        "HIT "
        + " ".join(
            (
                _kv("stream", h.get("stream_id", "")),
                _kv("dir", h.get("direction", "")),
                _kv("offset", h.get("offset", "")),
                _kv("match", _flat(h.get("match", ""), 120)),
                _kv("context", _flat(h.get("context", ""), 240)),
            )
        )
        for h in (data.search_hits[: data.top_n] if data.top_n > 0 else data.search_hits)
    ]
    if hit_lines:
        lines.extend(_section("SEARCH HITS", hit_lines))

    lines.extend([_SECTION, "end of report", _SECTION, ""])
    return "\n".join(lines)
