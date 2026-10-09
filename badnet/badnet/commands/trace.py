"""``badnet trace`` - follow the conversation, one packet at a time.

Where ``stream`` reassembles a whole TCP stream, ``trace`` shows the ordered
packet-level view an analyst uses to reason about timing, retransmissions and
connection setup: frame number, time, endpoints, flags, length, and the
dissector's one-line info column.  Filters narrow the view to one host, port,
transport or TCP stream.

tshark is required because packet-level detail is exactly what it is best at;
there is no Scapy fallback here, and a clear missing-dependency error is raised
instead.  Payload bytes are decoded with ``errors="replace"`` and printed through
Rich, which escapes control characters - capture content is never executed.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from badnet.errors import MissingDependencyError, UsageError
from badnet.integrations import tshark
from badnet.reporting import terminal as term
from badnet.utils.filesystem import human_size
from badnet.utils.logging import get_logger
from badnet.utils.textutil import safe_text_preview

if TYPE_CHECKING:  # pragma: no cover
    from badnet.cli import RunContext

log = get_logger("commands.trace")

#: Columns requested for the trace view.  A small list keeps one tshark launch
#: cheap even on a large capture.
TRACE_FIELDS: tuple[str, ...] = (
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "_ws.col.Protocol",
    "_ws.col.Info",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.flags",
    "tcp.stream",
    "data.data",
    "http.file_data",
)

_IDX = {name: i for i, name in enumerate(TRACE_FIELDS)}

_TRANSPORTS = ("tcp", "udp")


def run(
    ctx: RunContext,
    capture: Path,
    *,
    stream_id: int | None = None,
    host: str | None = None,
    port: int | None = None,
    protocol: str | None = None,
    follow: bool = False,
    payload: bool = False,
) -> object:
    """Show a filtered packet trace, or follow one TCP stream as text."""
    info = tshark.detect(tshark_override=ctx.config.tshark_path)
    if not info.available:
        raise MissingDependencyError(
            "tshark is not installed",
            hint="install it with: sudo apt install tshark",
        )

    if protocol is not None:
        protocol = protocol.lower()
        if protocol not in _TRANSPORTS:
            raise UsageError(
                f"unknown --proto {protocol!r}",
                hint="choose one of: tcp, udp",
            )
    if port is not None and not (1 <= port <= 65535):
        raise UsageError(f"--port must be between 1 and 65535, got {port}")

    if follow:
        if stream_id is None:
            raise UsageError("--follow needs a stream to follow", hint="add --stream N")
        return _follow(ctx, info, capture, stream_id)

    display_filter = _build_filter(stream_id=stream_id, host=host, port=port, protocol=protocol)
    return _list(ctx, info, capture, display_filter=display_filter, payload=payload)


# ---------------------------------------------------------------------- filter


def _build_filter(
    *,
    stream_id: int | None,
    host: str | None,
    port: int | None,
    protocol: str | None,
) -> str:
    """Compose a tshark display filter from the requested selectors."""
    clauses: list[str] = []
    if stream_id is not None:
        clauses.append(f"tcp.stream == {int(stream_id)}")
    if host:
        clauses.append(_host_clause(host))
    if port is not None:
        clauses.append(f"(tcp.port == {int(port)} || udp.port == {int(port)})")
    if protocol:
        clauses.append(protocol)
    return " && ".join(clauses)


def _host_clause(host: str) -> str:
    """Build a display-filter clause for a literal IP address.

    ``ip.addr``/``ipv6.addr`` want an unquoted address literal; wrapping the value
    in quotes makes tshark treat it as a string and refuse to convert it, which
    fails the whole invocation.  Hostnames are not resolvable in a display filter
    (and ``-n`` disables name resolution anyway), so anything that is not a
    literal IPv4/IPv6 address is rejected up front with a clear message.
    """
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise UsageError(
            f"--host must be an IPv4 or IPv6 address, got {host!r}",
            hint="use the address shown by 'badnet info <capture>'",
        ) from None
    field = "ip.addr" if address.version == 4 else "ipv6.addr"
    return f"{field} == {address}"


# ---------------------------------------------------------------------- listing


def _list(
    ctx: RunContext,
    info: tshark.TsharkInfo,
    capture: Path,
    *,
    display_filter: str,
    payload: bool,
) -> object:
    cap = ctx.g.limit if ctx.g.limit is not None else ctx.config.output.default_limit
    records: list[dict] = []
    total = 0
    with term.progress(ctx.console(), "tracing", total=None, enabled=not ctx.g.wants_json) as bar:
        for row in tshark.iter_field_rows(
            info,
            capture,
            fields=TRACE_FIELDS,
            display_filter=display_filter or None,
            max_packets=ctx.g.max_packets,
        ):
            total += 1
            if len(records) < cap:
                records.append(_record(row, include_payload=payload))
            elif total == cap + 1:
                bar.update(description="truncated", msg="")
        bar.update(description="done", msg="")

    if ctx.g.wants_json:
        ctx.emit_json(
            {
                "capture": str(capture),
                "filter": display_filter or None,
                "total": total,
                "shown": len(records),
                "packets": records,
            }
        )
        return records

    console = ctx.console()
    ctx.banner(capture.name)
    subtitle = display_filter or "all packets"
    term.section(console, "Packet trace", subtitle=subtitle)
    if not records:
        console.print("  [dim]no packets matched the filter[/dim]")
        return records

    table = term.data_table(
        ["#", "time", "source", "destination", "proto", "len", "info"],
        [
            [
                r["number"],
                r["time"],
                r["source"],
                r["destination"],
                r["protocol"],
                human_size(r["length"]),
                r["info"],
            ]
            for r in records
        ],
    )
    console.print(table)
    if total > len(records):
        console.print(
            f"  [dim]{total - len(records)} more packet(s) matched; "
            "raise --limit or narrow with --host/--port/--stream[/dim]"
        )
    if payload:
        _print_payloads(console, records)
    return records


def _record(row: list[str], *, include_payload: bool) -> dict:
    """Turn one raw tshark row into a display record."""
    number = _field(row, "frame.number")
    ts = _field(row, "frame.time_epoch")
    source = _endpoint(row, "ip.src", "ipv6.src", "tcp.srcport", "udp.srcport")
    destination = _endpoint(row, "ip.dst", "ipv6.dst", "tcp.dstport", "udp.dstport")
    record: dict = {
        "number": int(number) if number.isdigit() else number,
        "timestamp": _float(ts),
        "time": _format_time(ts),
        "source": source,
        "destination": destination,
        "protocol": _field(row, "_ws.col.Protocol"),
        "length": _int(_field(row, "frame.len")) or 0,
        "info": _field(row, "_ws.col.Info"),
        "tcp_stream": _int(_field(row, "tcp.stream")),
        "tcp_flags": _field(row, "tcp.flags") or None,
    }
    if include_payload:
        binary = _field(row, "data.data") or _field(row, "http.file_data")
        record["payload_preview"] = safe_text_preview(_decode_hex(binary), max_len=256)
    return record


def _print_payloads(console, records: list[dict]) -> None:
    for record in records:
        preview = record.get("payload_preview")
        if not preview:
            continue
        term.section(console, f"packet {record['number']} payload", subtitle=record["protocol"])
        console.print(term.group(preview))


# ---------------------------------------------------------------------- follow


def _follow(ctx: RunContext, info: tshark.TsharkInfo, capture: Path, stream_id: int) -> object:
    """Print tshark's own ASCII follow of one TCP stream."""
    from badnet.utils.subprocess import run_tool

    args = [
        tshark.require(info),
        "-r",
        str(capture),
        "-n",
        "-q",
        "-z",
        f"follow,tcp,ascii,{int(stream_id)}",
    ]
    if ctx.g.max_packets:
        args += ["-c", str(int(ctx.g.max_packets))]
    result = run_tool(args, timeout=600.0, max_output=16 * 1024 * 1024)
    if not result.ok:
        tail = result.error_text().strip().splitlines()
        raise UsageError(
            f"tshark could not follow stream {stream_id}",
            hint=tail[-1] if tail else "check the stream id with 'badnet stream <capture>'",
        )

    text = result.text(errors="replace")
    if ctx.g.wants_json:
        ctx.emit_json(
            {
                "capture": str(capture),
                "stream_id": stream_id,
                "follow": text,
            }
        )
        return text

    console = ctx.console()
    ctx.banner(capture.name)
    term.section(console, f"Follow TCP stream {stream_id}", subtitle="tshark ascii view")
    console.print(term.group(text))
    return text


# ---------------------------------------------------------------- field helpers


def _field(row: list[str], name: str) -> str:
    idx = _IDX.get(name)
    if idx is None or idx >= len(row):
        return ""
    return row[idx]


def _endpoint(row: list[str], v4_name: str, v6_name: str, tcp_port: str, udp_port: str) -> str:
    address = _field(row, v4_name) or _field(row, v6_name)
    port = _field(row, tcp_port) or _field(row, udp_port)
    if address and port:
        return f"{address}:{port}"
    return address or "-"


def _int(value: str) -> int | None:
    try:
        return int(value.strip().split(",")[0])
    except (ValueError, AttributeError):
        return None


def _float(value: str) -> float | None:
    try:
        return float(value.strip().split(",")[0])
    except (ValueError, AttributeError):
        return None


def _format_time(epoch: str) -> str:
    ts = _float(epoch)
    if ts is None:
        return "-"
    try:
        return datetime.fromtimestamp(ts, tz=UTC).strftime("%H:%M:%S.%f")[:-3]
    except (OverflowError, OSError, ValueError):
        return "-"


def _decode_hex(value: str) -> bytes:
    return tshark.decode_hex_field(value)
