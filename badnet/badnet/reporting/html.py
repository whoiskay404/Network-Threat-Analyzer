"""Self-contained offline HTML report.

Design constraints, all of which exist because capture content is hostile input:

* **No external resources.**  The CSS is inlined and there is no JavaScript, no
  CDN, no web font and no ``<img>``.  The file opens from a case directory on an
  air-gapped machine and never makes a network request.
* **Everything is escaped.**  Every value that came from the capture - stream
  bytes, HTTP headers, filenames, DNS labels, decoded strings - goes through
  :func:`html.escape` with ``quote=True``.  A capture containing the literal text
  ``<script>alert(1)</script>`` must render as visible text, never as markup.
  :func:`render` is the only place markup is produced, so the escaping cannot be
  forgotten at a call site.
* **No active content.**  We never emit ``<script>``, ``on*`` handlers,
  ``javascript:`` URLs or ``<style>`` built from untrusted text.

The report reads as an investigation, not a data dump: a table of contents, an
overview, a host inventory (who was on the wire and what they did), protocols,
HTTP activity with the search queries people typed, findings grouped by
severity, then the raw datasets.  The report is a pure function of
already-collected data: it never re-reads the capture and never decides
anything.  :mod:`badnet.reporting.text` renders the same data as a greppable
plain-text file.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from html import escape
from typing import Any, cast

from badnet.utils.filesystem import human_size

#: Severity -> CSS class.  Kept here so the palette and the data model cannot
#: drift apart.
_SEVERITY_CLASS = {
    "high": "sev-high",
    "medium": "sev-medium",
    "low": "sev-low",
    "info": "sev-info",
}

_SEVERITY_ORDER = ("high", "medium", "low", "info")

_CSS = """\
:root{--bg:#12141a;--panel:#1a1d26;--ink:#e6e8ee;--dim:#9aa3b2;--line:#2b3040;--accent:#6aa9ff;--good:#7ee0a0;--warn:#ffce6a;--bad:#ff7a7a}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
header{padding:24px 32px;border-bottom:1px solid var(--line);background:var(--panel)}
h1{margin:0 0 6px;font-size:22px}
h2{margin:0 0 12px;font-size:16px;color:var(--accent)}
h3{margin:18px 0 8px;font-size:14px;color:var(--dim)}
sub{color:var(--dim)}
main{padding:24px 32px;max-width:1280px;margin:0 auto}
section{margin:0 0 36px;scroll-margin-top:12px}
nav.toc{padding:12px 32px;background:var(--panel);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5}
nav.toc a{margin-right:16px;font-size:13px;color:var(--dim)}
nav.toc a:hover{color:var(--accent)}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:10px 0}
.card{border:1px solid var(--line);border-radius:8px;padding:10px 16px;background:var(--panel);min-width:120px}
.card .v{font-size:20px;font-weight:700}
.card .k{color:var(--dim);font-size:12px}
.chip{display:inline-block;padding:2px 10px;border-radius:10px;font-size:12px;border:1px solid var(--line);margin-right:6px}
table{border-collapse:collapse;width:100%;margin:8px 0}
th,td{border:1px solid var(--line);padding:6px 10px;text-align:left;vertical-align:top}
th{background:var(--panel);color:var(--dim);font-weight:600}
td.num{text-align:right}
tr:nth-child(even) td{background:rgba(255,255,255,.015)}
.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;border:1px solid var(--line)}
.status-complete{color:var(--good)}
.status-incomplete,.status-failed{color:var(--bad)}
.note{padding:8px 12px;border-left:3px solid var(--accent);background:var(--panel);margin:8px 0;color:var(--dim)}
.warn{border-left-color:var(--warn)}
.finding{padding:10px 12px;border:1px solid var(--line);border-radius:6px;margin:8px 0;background:var(--panel)}
.finding .title{font-weight:700}
.sev-high{color:var(--bad)}.sev-medium{color:var(--warn)}.sev-low{color:#9adcff}.sev-info{color:var(--dim)}
.meta{color:var(--dim);font-size:12px}
pre{white-space:pre-wrap;word-break:break-word;background:#0e1016;border:1px solid var(--line);padding:8px;border-radius:4px;margin:6px 0 0;overflow:auto}
footer{padding:16px 32px;color:var(--dim);border-top:1px solid var(--line);font-size:12px}
.empty{color:var(--dim);font-style:italic}
code{color:var(--accent)}
.bar{display:inline-block;height:10px;background:var(--accent);border-radius:3px;vertical-align:middle;margin-right:6px}
"""


@dataclass(slots=True)
class ReportData:
    """Everything the HTML renderer needs, already normalised to plain data.

    All values are treated as untrusted text.  There is no type distinction that
    would let a string bypass escaping.
    """

    case_name: str
    input_path: str = ""
    input_sha256: str = ""
    input_size: int = 0
    input_format: str = ""
    status: str = "complete"
    created: str = ""
    generated: str = ""
    degraded: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    facts: list[tuple[str, str]] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    protocols: list[dict] = field(default_factory=list)
    talkers: list[dict] = field(default_factory=list)
    streams: list[dict] = field(default_factory=list)
    artifacts: list[dict] = field(default_factory=list)
    search_hits: list[dict] = field(default_factory=list)

    hosts: list[dict] = field(default_factory=list)
    http_requests: list[dict] = field(default_factory=list)
    search_queries: list[dict] = field(default_factory=list)
    http_stats: dict = field(default_factory=dict)
    severity_counts: dict[str, int] = field(default_factory=dict)

    top_n: int = 20
    """Maximum rows per table before a 'showing N of M' note is added."""


def _esc(value: object) -> str:
    """Escape any value for use in element text or a quoted attribute."""
    return escape("" if value is None else str(value), quote=True)


def _to_int(value: object) -> int:
    """Best-effort int for a value that may have been hand-edited in a case file."""
    try:
        return int(cast(Any, value))
    except (TypeError, ValueError):
        return 0


def _table(
    columns: Sequence[object],
    rows: Sequence[Sequence[object]],
    *,
    numeric: set[int] | None = None,
) -> str:
    """Render a table, escaping every column name and cell."""
    numeric = numeric or set()
    head = "".join(f"<th>{_esc(c)}</th>" for c in columns)
    body = []
    for row in rows:
        cells = []
        for index, cell in enumerate(row):
            cls = ' class="num"' if index in numeric else ""
            cells.append(f"<td{cls}>{_esc(cell)}</td>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def _capped(rows: list, top_n: int) -> tuple[list, str]:
    """Return the first *top_n* rows and an honest note about what was hidden."""
    if top_n > 0 and len(rows) > top_n:
        return rows[:top_n], f"showing {top_n} of {len(rows)} rows"
    return rows, ""


def _note(note: str) -> str:
    return f'<p class="meta">{_esc(note)}</p>' if note else ""


def _services(value: object) -> str:
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value) or "-"
    return str(value or "-")


def _findings_html(findings: list[dict], top_n: int) -> str:
    if not findings:
        return '<p class="empty">No indicator matched the configured signatures.</p>'
    shown, note = _capped(findings, top_n)
    parts = []
    if note:
        parts.append(_note(note))

    counts: dict[str, int] = {}
    for finding in shown:
        severity = str(finding.get("severity", "info")).lower()
        counts[severity] = counts.get(severity, 0) + 1
    chips = " ".join(
        f'<span class="chip {_SEVERITY_CLASS.get(name, "sev-info")}">{name}: {count}</span>'
        for name, count in counts.items()
    )
    parts.append(f"<p>{chips}</p>")

    for severity in _SEVERITY_ORDER:
        group = [f for f in shown if str(f.get("severity", "info")).lower() == severity]
        if not group:
            continue
        cls = _SEVERITY_CLASS.get(severity, "sev-info")
        parts.append(f'<h3 class="{cls}">{_esc(severity.capitalize())} ({len(group)})</h3>')
        for finding in group:
            title = _esc(finding.get("title", ""))
            parts.append('<div class="finding">')
            parts.append(f'<div class="title {cls}">[{_esc(severity)}] {title}</div>')
            category = _esc(finding.get("category", ""))
            confidence = _esc(finding.get("confidence", ""))
            detector = _esc(finding.get("detector", "") or "n/a")
            parts.append(
                f'<div class="meta">category {category} - confidence {confidence} - detector {detector}</div>'
            )
            explanation = finding.get("explanation")
            if explanation:
                parts.append(f"<p>{_esc(explanation)}</p>")
            evidence = finding.get("evidence")
            if evidence:
                parts.append(f"<pre>{_esc(evidence)}</pre>")
            source = finding.get("source")
            if source:
                parts.append(f'<div class="meta">source: {_esc(source)}</div>')
            parts.append("</div>")
    return "".join(parts)


def _hosts_html(hosts: list[dict], top_n: int) -> str:
    if not hosts:
        return '<p class="empty">No IP addresses were recorded in this capture.</p>'
    total_bytes = sum(_to_int(h.get("bytes", 0)) for h in hosts) or 1
    shown, note = _capped(hosts, top_n)
    rows = []
    for h in shown:
        share = min(100, 100 * _to_int(h.get("bytes", 0)) // total_bytes)
        peers = h.get("peers") or []
        top_peer = peers[0].get("ip", "-") if peers else "-"
        rows.append(
            [
                h.get("ip", ""),
                h.get("scope", ""),
                h.get("role", ""),
                h.get("packets", ""),
                f"{human_size(_to_int(h.get('bytes', 0)))} ({share}%)",
                f"{human_size(_to_int(h.get('sent_bytes', 0)))} / "
                f"{human_size(_to_int(h.get('recv_bytes', 0)))}",
                h.get("conversations", ""),
                _services(h.get("services")),
                top_peer,
            ]
        )
    table = _table(
        [
            "ip address",
            "scope",
            "role",
            "packets",
            "bytes (share)",
            "sent / received",
            "conversations",
            "services",
            "top peer",
        ],
        rows,
        numeric={3, 4, 5, 6},
    )
    return _note(note) + table


def _protocols_html(protocols: list[dict], top_n: int) -> str:
    if not protocols:
        return '<p class="empty">No protocol statistics recorded.</p>'
    # Protocol counters overlap (every TLS packet is also an IP packet), so a
    # percentage of the total would be a lie; the bar is relative to the busiest
    # protocol instead.
    busiest = max((_to_int(p.get("packets", 0)) for p in protocols), default=1) or 1
    shown, note = _capped(protocols, top_n)
    rows = []
    for p in shown:
        share = min(100.0, 100 * _to_int(p.get("packets", 0)) / busiest)
        bar = f'<span class="bar" style="width:{share:.0f}%"></span>{share:.0f}%'
        rows.append(
            [
                p.get("name", ""),
                p.get("packets", ""),
                human_size(_to_int(p.get("bytes", 0))) if p.get("bytes") is not None else "-",
                bar,
            ]
        )
    head = "".join(f"<th>{_esc(c)}</th>" for c in ("protocol", "packets", "bytes", "vs busiest"))
    body = "".join(
        "<tr>"
        f"<td>{_esc(row[0])}</td>"
        f'<td class="num">{_esc(row[1])}</td>'
        f'<td class="num">{_esc(row[2])}</td>'
        f"<td>{row[3]}</td>"  # the bar is numeric markup built above, never text
        "</tr>"
        for row in rows
    )
    return _note(note) + f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _http_html(requests: list[dict], stats: dict, top_n: int) -> str:
    if not requests and not stats:
        return '<p class="empty">No HTTP exchanges were parsed.</p>'
    parts = []
    cards = [
        ("requests", stats.get("requests", 0)),
        ("responses", stats.get("responses", 0)),
        ("hosts", stats.get("unique_hosts", 0)),
        ("paths", stats.get("unique_paths", 0)),
    ]
    parts.append(
        '<div class="cards">'
        + "".join(
            f'<div class="card"><div class="v">{_esc(v)}</div><div class="k">{_esc(k)}</div></div>'
            for k, v in cards
        )
        + "</div>"
    )

    methods = stats.get("methods") or {}
    if methods:
        parts.append("<h3>Methods</h3>")
        parts.append(_table(["method", "count"], [[k, v] for k, v in methods.items()], numeric={1}))
    statuses = stats.get("statuses") or {}
    if statuses:
        parts.append("<h3>Response statuses</h3>")
        parts.append(
            _table(["status", "count"], [[k, v] for k, v in statuses.items()], numeric={1})
        )
    top_hosts = stats.get("top_hosts") or []
    if top_hosts:
        parts.append("<h3>Hosts contacted</h3>")
        parts.append(_table(["host", "requests"], [[h, c] for h, c in top_hosts], numeric={1}))
    top_paths = stats.get("top_paths") or []
    if top_paths:
        parts.append("<h3>Top paths</h3>")
        parts.append(_table(["path", "hits"], [[p, c] for p, c in top_paths], numeric={1}))

    if requests:
        parts.append("<h3>Every request</h3>")
        shown, note = _capped(requests, top_n)
        rows = [
            [
                r.get("method", ""),
                r.get("host", ""),
                r.get("path", ""),
                (str(r.get("query") or "")[:80]),
                r.get("status", "") if r.get("status") is not None else "-",
                r.get("stream_id", ""),
            ]
            for r in shown
        ]
        parts.append(
            _note(note)
            + _table(
                ["method", "host", "path", "query", "status", "stream"],
                rows,
                numeric={4, 5},
            )
        )
    return "".join(parts)


def _queries_html(queries: list[dict], top_n: int) -> str:
    if not queries:
        return '<p class="empty">No search-box parameters were seen in HTTP traffic.</p>'
    shown, note = _capped(queries, top_n)
    rows = [
        [
            q.get("parameter", ""),
            q.get("value", ""),
            q.get("kind", ""),
            q.get("host", ""),
            q.get("method", ""),
            q.get("path", ""),
            q.get("stream_id", ""),
        ]
        for q in shown
    ]
    return _note(note) + _table(
        ["parameter", "value", "from", "host", "method", "path", "stream"],
        rows,
        numeric={6},
    )


def _notes_html(warnings: list[str], degraded: list[str]) -> str:
    parts = []
    for warning in warnings:
        parts.append(f'<div class="note warn">warning: {_esc(warning)}</div>')
    for note in degraded:
        parts.append(f'<div class="note">degraded: {_esc(note)}</div>')
    return "".join(parts)


def _toc(data: ReportData) -> str:
    entries = [
        ("overview", "Overview"),
        ("hosts", "Hosts"),
        ("protocols", "Protocols"),
    ]
    if data.http_requests or data.http_stats:
        entries.append(("http", "HTTP"))
    if data.search_queries:
        entries.append(("queries", "Search queries"))
    entries.append(("findings", "Findings"))
    if data.streams:
        entries.append(("streams", "Streams"))
    if data.artifacts:
        entries.append(("files", "Files"))
    if data.search_hits:
        entries.append(("search", "Search hits"))
    links = "".join(f'<a href="#{anchor}">{_esc(label)}</a>' for anchor, label in entries)
    return f'<nav class="toc">{links}</nav>'


def render(data: ReportData) -> str:
    """Render *data* to a complete HTML document.

    Every dynamic value passes through :func:`_esc`.  The only literal markup in
    the output is authored in this module.
    """
    status = str(data.status or "unknown")
    status_class = f"status-{status}" if status in {"complete", "incomplete", "failed"} else ""

    facts_rows = [[k, v] for k, v in data.facts]
    facts = _table(["fact", "value"], facts_rows)

    hosts = _hosts_html(data.hosts, data.top_n)
    protocols = _protocols_html(data.protocols, data.top_n)

    talker_rows = [
        [
            t.get("name", ""),
            t.get("packets", ""),
            human_size(_to_int(t.get("bytes", 0))) if _to_int(t.get("bytes", 0)) else "-",
        ]
        for t in _capped(data.talkers, data.top_n)[0]
    ]
    # The host inventory supersedes raw talker counts; the fallback only shows
    # when no connections were recorded at all.
    talkers = (
        _table(["endpoint", "packets", "bytes"], talker_rows, numeric={1, 2})
        if talker_rows and not data.hosts
        else ""
    )

    http = _http_html(data.http_requests, data.http_stats, data.top_n)
    queries = _queries_html(data.search_queries, data.top_n)

    stream_rows = [
        [
            s.get("stream_id", ""),
            s.get("proto", ""),
            f"{s.get('client', '')} -> {s.get('server', '')}",
            s.get("app_protocol", ""),
            s.get("packets", ""),
            human_size(_to_int(s.get("bytes", 0))),
        ]
        for s in _capped(data.streams, data.top_n)[0]
    ]
    streams = (
        _table(
            ["stream", "proto", "endpoints", "application", "packets", "bytes"],
            stream_rows,
            numeric={0, 4, 5},
        )
        if stream_rows
        else '<p class="empty">No TCP streams were reassembled.</p>'
    )

    artifact_rows = [
        [
            a.get("name", ""),
            a.get("detected_type", ""),
            human_size(_to_int(a.get("size", 0))),
            a.get("method", ""),
            a.get("sha256", "") or "",
        ]
        for a in _capped(data.artifacts, data.top_n)[0]
    ]
    artifacts = (
        _table(["file", "type", "size", "method", "sha256"], artifact_rows, numeric={2})
        if artifact_rows
        else '<p class="empty">No files were recovered.</p>'
    )

    hit_rows = [
        [
            h.get("stream_id", ""),
            h.get("direction", ""),
            h.get("offset", ""),
            h.get("match", ""),
            h.get("context", ""),
        ]
        for h in _capped(data.search_hits, data.top_n)[0]
    ]
    hits = (
        _table(["stream", "direction", "offset", "match", "context"], hit_rows, numeric={0, 2})
        if hit_rows
        else ""
    )

    digest = data.input_sha256 or "unavailable"
    footer = (
        "Generated by BADNET. Capture content is untrusted and is rendered as "
        "escaped text. This file is self-contained: it loads no scripts, styles or "
        "images from the network."
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BADNET report - {_esc(data.case_name)}</title>
<style>{_CSS}</style>
</head>
<body>
<header>
<h1>BADNET report: {_esc(data.case_name)}</h1>
<sub>status <span class="badge {_esc(status_class)}">{_esc(status)}</span> &middot; generated {_esc(data.generated)} &middot; capture {_esc(data.input_path)}</sub>
</header>
{_toc(data)}
<main>
<section id="overview">
<h2>1. Overview</h2>
{facts}
<pre>input : {_esc(data.input_path)}
sha256: {_esc(digest)}</pre>
{_notes_html(data.warnings, data.degraded)}
</section>
<section id="hosts">
<h2>2. Hosts on the wire</h2>
{hosts}
</section>
<section id="protocols">
<h2>3. Protocols</h2>
{protocols}
{f"<h3>All talkers</h3>{talkers}" if talkers else ""}
</section>
<section id="http">
<h2>4. HTTP activity</h2>
{http}
</section>
<section id="queries">
<h2>5. Search queries</h2>
{queries}
</section>
<section id="findings">
<h2>6. Findings</h2>
{_findings_html(data.findings, data.top_n)}
</section>
<section id="streams">
<h2>7. TCP streams</h2>
{streams}
</section>
<section id="files">
<h2>8. Recovered files</h2>
{artifacts}
</section>
{f'<section id="search"><h2>9. Search hits</h2>{hits}</section>' if hits else ""}
</main>
<footer>{_esc(footer)}</footer>
</body>
</html>
"""
