"""Report digest: turn raw case rows into the tables a human reads.

The pipeline writes datasets (connections, http, findings ...) as they run; this
module is the single place that turns those rows into the *views* an
investigator actually asks for:

* a **host inventory** - every IP on the wire, how much it talked, whether it
  was a client, a server or both, and which services it touched;
* an **HTTP table** - every parsed request with its response status;
* **search queries** - the values people (or malware) typed into search boxes,
  pulled out of query strings and form bodies;
* **threat-ranked findings** - active-intrusion signals first, then credentials,
  then supporting context.

Everything here operates on plain dicts so the same code serves a live run and
a rebuild from a case directory.  Every collection is bounded: a hostile capture
must not be able to make the report grow without limit.
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, cast
from urllib.parse import parse_qsl

#: Ranked finding categories for defensive triage: earlier = investigate first.
#: The order mirrors :class:`badnet.models.finding.Category` so the two cannot
#: drift apart silently.
CATEGORY_ORDER = (
    "ransomware",
    "c2",
    "exfiltration",
    "lateral_movement",
    "exploit",
    "credential",
    "secret",
    "scan",
    "anomaly",
    "endpoint",
    "port",
    "dns",
    "tls",
    "http",
    "artifact",
    "encoding",
    "metadata",
    "data",
)

_CATEGORY_RANK = {name: i for i, name in enumerate(CATEGORY_ORDER)}

_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_CONFIDENCE_RANK = {"high": 2, "medium": 1, "low": 0}

#: Query/body parameter names that mean "someone searched for this".
SEARCH_PARAM_NAMES = frozenset(
    {
        "q",
        "query",
        "search",
        "searchterm",
        "search_query",
        "s",
        "keyword",
        "keywords",
        "kw",
        "term",
        "text",
        "find",
        "lookfor",
        "what",
    }
)

#: Bounds that keep a hostile capture from inflating the report.
MAX_QUERY_VALUE = 200
MAX_PARAMS_PER_MESSAGE = 40
MAX_PEERS_PER_HOST = 8
MAX_PORTS_PER_HOST = 8

_SEVERITY_ORDER = ("high", "medium", "low", "info")


def _to_int(value: object) -> int:
    try:
        return int(cast(Any, value))
    except (TypeError, ValueError):
        return 0


def _to_float(value: object) -> float:
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0.0


def fmt_ts(value: object) -> str:
    """Render an epoch timestamp as an ISO-8601 UTC string ('-' when absent)."""
    ts = _to_float(value)
    if not ts:
        return "-"
    try:
        return datetime.fromtimestamp(ts, UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return str(value)


def category_rank(category: object) -> int:
    """Position of *category* in the triage ranking (unknown categories go last)."""
    return _CATEGORY_RANK.get(str(category), len(CATEGORY_ORDER))


def finding_sort_key(finding: dict) -> tuple:
    """Sort key placing the most valuable finding first."""
    return (
        category_rank(finding.get("category")),
        -_SEVERITY_RANK.get(str(finding.get("severity")), 0),
        -_CONFIDENCE_RANK.get(str(finding.get("confidence")), 0),
        str(finding.get("title", "")),
    )


def rank_findings(findings: list[dict]) -> list[dict]:
    """Return *findings* ordered for a human reader: flags before trivia."""
    return sorted(findings, key=finding_sort_key)


def severity_counts(findings: list[dict]) -> dict[str, int]:
    """Counts per severity, always in high -> info order, zero values included."""
    counts = Counter(str(f.get("severity", "info")).lower() for f in findings)
    return {name: counts.get(name, 0) for name in _SEVERITY_ORDER}


def _scope_of(ip: str) -> str:
    """Coarse classification so an analyst can spot internal vs external hosts."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if addr.is_multicast:
        return "multicast"
    if addr.is_unspecified:
        return "unspecified"
    if addr.is_reserved:
        return "broadcast" if str(addr) == "255.255.255.255" else "reserved"
    if addr.is_private:
        return "private"
    return "public"


def host_inventory(connections: list[dict], *, top_n: int = 0) -> list[dict]:
    """One row per IP address, sorted by total traffic (busiest first).

    Each row answers the questions an analyst opens with: who was on the wire,
    how much did they talk, were they initiating or serving, and what did they
    touch.  ``top_n`` caps the list; callers render an honest note when rows
    were cut.
    """
    hosts: dict[str, dict] = {}

    def slot(ip: str) -> dict:
        row = hosts.get(ip)
        if row is None:
            row = {
                "ip": ip,
                "scope": _scope_of(ip),
                "packets": 0,
                "bytes": 0,
                "sent_packets": 0,
                "sent_bytes": 0,
                "recv_packets": 0,
                "recv_bytes": 0,
                "conversations": 0,
                "as_client": 0,
                "as_server": 0,
                "contacted": Counter(),
                "offered": Counter(),
                "peers": Counter(),
                "dest_ports": Counter(),
                "first_seen": None,
                "last_seen": None,
            }
            hosts[ip] = row
        return row

    for conn in connections:
        a_ip = str(conn.get("a_ip", ""))
        b_ip = str(conn.get("b_ip", ""))
        if not a_ip or not b_ip:
            continue
        client = str(conn.get("client_ip", ""))
        server = str(conn.get("server_ip", ""))
        service = str(conn.get("service") or conn.get("proto") or "").lower() or "unknown"
        packets = _to_int(conn.get("packets"))
        total_bytes = _to_int(conn.get("bytes"))
        a_to_b_bytes = _to_int(conn.get("a_to_b_bytes"))
        a_to_b_packets = _to_int(conn.get("a_to_b_packets"))
        if client == a_ip:
            c_bytes, c_packets = a_to_b_bytes, a_to_b_packets
        else:
            c_bytes = total_bytes - a_to_b_bytes
            c_packets = packets - a_to_b_packets
        s_bytes, s_packets = total_bytes - c_bytes, packets - c_packets

        first = _to_float(conn.get("first_seen")) or None
        last = _to_float(conn.get("last_seen")) or None

        for ip, sent_b, sent_p, recv_b, recv_p in (
            (a_ip if client == a_ip else b_ip, c_bytes, c_packets, s_bytes, s_packets),
            (b_ip if client == a_ip else a_ip, s_bytes, s_packets, c_bytes, c_packets),
        ):
            row = slot(ip)
            row["packets"] += sent_p + recv_p
            row["bytes"] += sent_b + recv_b
            row["sent_packets"] += sent_p
            row["sent_bytes"] += sent_b
            row["recv_packets"] += recv_p
            row["recv_bytes"] += recv_b
            row["conversations"] += 1
            if first and (row["first_seen"] is None or first < row["first_seen"]):
                row["first_seen"] = first
            if last and (row["last_seen"] is None or last > row["last_seen"]):
                row["last_seen"] = last

        if client:
            client_row = slot(client)
            client_row["as_client"] += 1
            client_row["contacted"][service] += 1
            client_row["dest_ports"][_to_int(conn.get("server_port"))] += 1
            client_row["peers"][server] += total_bytes
        if server:
            server_row = slot(server)
            server_row["as_server"] += 1
            server_row["offered"][service] += 1
            server_row["peers"][client] += total_bytes

    rows = []
    for row in hosts.values():
        if row["as_client"] and row["as_server"]:
            role = "both"
        elif row["as_client"]:
            role = "client"
        elif row["as_server"]:
            role = "server"
        else:
            role = "unknown"
        services = [name for name, _ in (row["contacted"] + row["offered"]).most_common()]
        peers = [
            {"ip": ip, "bytes": nbytes}
            for ip, nbytes in row["peers"].most_common(MAX_PEERS_PER_HOST)
            if ip
        ]
        dest_ports = [port for port, _ in row["dest_ports"].most_common(MAX_PORTS_PER_HOST) if port]
        rows.append(
            {
                "ip": row["ip"],
                "scope": row["scope"],
                "role": role,
                "packets": row["packets"],
                "bytes": row["bytes"],
                "sent_packets": row["sent_packets"],
                "sent_bytes": row["sent_bytes"],
                "recv_packets": row["recv_packets"],
                "recv_bytes": row["recv_bytes"],
                "conversations": row["conversations"],
                "services": services[:8],
                "peers": peers,
                "dest_ports": dest_ports,
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
            }
        )
    rows.sort(key=lambda r: (-r["bytes"], -r["packets"], r["ip"]))
    if top_n > 0:
        rows = rows[:top_n]
    return rows


def _parse_params(raw: str | None) -> list[tuple[str, str]]:
    """Parse a query string or form body into bounded (name, value) pairs."""
    if not raw:
        return []
    try:
        pairs = parse_qsl(raw, keep_blank_values=True, max_num_fields=MAX_PARAMS_PER_MESSAGE)
    except ValueError:
        return []
    return [(name[:80], value[:MAX_QUERY_VALUE]) for name, value in pairs[:MAX_PARAMS_PER_MESSAGE]]


def http_tables(exchanges: list[dict]) -> dict:
    """Build the HTTP view: per-request rows, aggregate stats, search queries.

    *exchanges* are the stored ``http`` dataset rows (``{"request": ...,
    "response": ...}``).  Search queries are taken from any query parameter
    whose name reads as a search box, plus urlencoded form bodies.
    """
    requests_rows: list[dict] = []
    search_rows: list[dict] = []
    methods: Counter = Counter()
    statuses: Counter = Counter()
    hosts: Counter = Counter()
    paths: Counter = Counter()

    for exchange in exchanges:
        if not isinstance(exchange, dict):
            continue
        req = exchange.get("request") or {}
        if not isinstance(req, dict):
            continue
        resp = exchange.get("response") or {}
        if not isinstance(resp, dict):
            resp = {}
        method = str(req.get("method", ""))
        host = str(req.get("host") or "")
        path = str(req.get("path") or req.get("uri") or "")
        query = str(req.get("query_string") or "") or None
        status = resp.get("status_code")
        stream_id = exchange.get("stream_id", req.get("stream_id"))
        row = {
            "method": method,
            "host": host,
            "path": path,
            "query": query,
            "status": status,
            "content_type": str(req.get("content_type") or "") or None,
            "user_agent": str(req.get("user_agent") or "") or None,
            "body_size": req.get("body_size"),
            "stream_id": stream_id,
            "src": req.get("src"),
            "dst": req.get("dst"),
            "ts": req.get("ts"),
        }
        requests_rows.append(row)
        if method:
            methods[method] += 1
        if status is not None:
            statuses[str(status)] += 1
        if host:
            hosts[host] += 1
        if path:
            paths[path] += 1

        for name, value in _parse_params(query):
            if name.lower() in SEARCH_PARAM_NAMES:
                search_rows.append(
                    {
                        "kind": "query",
                        "parameter": name,
                        "value": value,
                        "host": host,
                        "method": method,
                        "path": path,
                        "stream_id": stream_id,
                    }
                )
        content_type = str(req.get("content_type") or "").lower()
        if "application/x-www-form-urlencoded" in content_type:
            for name, value in _parse_params(str(req.get("body_preview") or "")):
                if name.lower() in SEARCH_PARAM_NAMES:
                    search_rows.append(
                        {
                            "kind": "body",
                            "parameter": name,
                            "value": value,
                            "host": host,
                            "method": method,
                            "path": path,
                            "stream_id": stream_id,
                        }
                    )

    stats = {
        "requests": len(requests_rows),
        "responses": sum(1 for r in requests_rows if r["status"] is not None),
        "unique_hosts": len(hosts),
        "unique_paths": len(paths),
        "methods": dict(methods.most_common()),
        "statuses": dict(statuses.most_common()),
        "top_hosts": [list(item) for item in hosts.most_common(20)],
        "top_paths": [list(item) for item in paths.most_common(20)],
    }
    return {
        "http_requests": requests_rows,
        "search_queries": search_rows,
        "http_stats": stats,
    }


@dataclass(slots=True)
class Sections:
    """Views computed from raw rows, ready for any renderer."""

    hosts: list[dict] = field(default_factory=list)
    http_requests: list[dict] = field(default_factory=list)
    search_queries: list[dict] = field(default_factory=list)
    http_stats: dict = field(default_factory=dict)
    severity_counts: dict[str, int] = field(default_factory=dict)
    findings: list[dict] = field(default_factory=list)


def compute_sections(
    *,
    connections: list[dict],
    exchanges: list[dict],
    findings: list[dict],
    top_n: int = 0,
) -> Sections:
    """Compute every derived view in one pass over the case rows."""
    http = http_tables(exchanges)
    return Sections(
        hosts=host_inventory(connections, top_n=top_n),
        http_requests=http["http_requests"],
        search_queries=http["search_queries"],
        http_stats=http["http_stats"],
        severity_counts=severity_counts(findings),
        findings=rank_findings(findings),
    )
