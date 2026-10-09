"""``badnet report`` - render the offline case reports.

The target may be a capture file or an existing case directory.  Given a capture
the pipeline runs first; given a case the report is rebuilt from what is already
on disk, so a report can be regenerated no matter how old the case is.

Three files land at the root of the case:

* ``report.html`` - the well-made reading copy: table of contents, host
  inventory, protocols, HTTP activity, search queries, findings by severity;
* ``report.txt`` - the same facts as greppable plain text, one record per line
  with a leading keyword (``HOST``, ``QUERY``, ``FINDING`` ...);
* ``report.json`` - the same data, machine-readable.

``analyze`` and ``auto`` write all three automatically; this command re-renders
them from an existing case without re-analysing.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from badnet.analyzers.orchestrator import run_case
from badnet.models.case import REPORT_HTML, REPORT_JSON, REPORT_TXT, utc_now_iso
from badnet.reporting import terminal as term
from badnet.reporting.digest import compute_sections
from badnet.reporting.html import ReportData, render
from badnet.reporting.text import render_text
from badnet.storage.casestore import CaseStore
from badnet.utils.filesystem import human_size, safe_join
from badnet.utils.logging import get_logger

if TYPE_CHECKING:  # pragma: no cover
    from badnet.cli import RunContext

log = get_logger("commands.report")


def _to_int(value: object) -> int:
    """Best-effort int for a metadata value that may have been hand-edited."""
    try:
        return int(cast(Any, value))
    except (TypeError, ValueError):
        return 0


def _options_str_list(value: object) -> list[str]:
    """Coerce a metadata value (JSON list or None) to a list of strings."""
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    return []


def run(ctx: RunContext, target: Path, *, top: int | None = None) -> Path:
    """Render the reports into the case and return the HTML path."""
    top_n = top or ctx.g.limit or ctx.config.output.top_n

    if (target / "metadata.json").is_file():
        store = CaseStore.open(target)
        data = _from_case(ctx, store, top_n=top_n)
        from badnet.models.case import SUMMARY_FILE

        if not (store.case.directory / SUMMARY_FILE).is_file():
            store.warn("report rendered from a case that has no summary.txt")
    else:
        with term.progress(
            ctx.console(), "analysing", total=None, enabled=not ctx.g.wants_json
        ) as bar:
            result = run_case(
                target,
                config=ctx.config,
                case_name=ctx.g.case_name,
                output_dir=ctx.g.output_dir,
                force=ctx.g.force,
                max_packets=ctx.g.max_packets,
                progress=bar,
                on_case_created=ctx.log_callback(),
            )
            bar.update(description="done", msg="")
        from badnet.commands.analyze import write_summary

        write_summary(ctx, result)
        store = result.case
        data = _from_result(ctx, result, top_n=top_n)

    html_path, text_path, json_path = _write_all(store, data)

    if ctx.g.wants_json:
        ctx.emit_json(
            {
                "case_dir": str(store.case.directory),
                "report": str(html_path),
                "report_text": str(text_path),
                "report_json": str(json_path),
                "bytes": html_path.stat().st_size,
                "findings": len(data.findings),
                "hosts": len(data.hosts),
                "streams": len(data.streams),
                "artifacts": len(data.artifacts),
            }
        )
        return html_path

    ctx.banner(store.case.name)
    term.section(ctx.console(), "Report")
    ctx.console().print(f"  [cyan]{html_path}[/cyan]  [dim](open in a browser)[/dim]")
    ctx.console().print(
        f"  [cyan]{text_path}[/cyan]  [dim](grep-able: grep '^HOST' {text_path.name})[/dim]"
    )
    ctx.console().print(
        f"  [dim]also wrote {json_path.name} "
        f"({human_size(html_path.stat().st_size)} html); "
        "self-contained: no scripts, styles or images load from the network[/dim]"
    )
    return html_path


def write_reports(ctx: RunContext, result, *, top_n: int | None = None) -> list[Path]:
    """Write ``report.html`` / ``report.txt`` / ``report.json`` after a run.

    Shared by ``analyze`` and ``auto`` so every full run leaves the readable
    reports next to the datasets, without needing a second command.
    """
    top_n = top_n or ctx.g.limit or ctx.config.output.top_n
    data = _from_result(ctx, result, top_n=top_n)
    html_path, text_path, _ = _write_all(result.case, data)
    return [html_path, text_path]


def _write_all(store: CaseStore, data: ReportData) -> tuple[Path, Path, Path]:
    """Render and persist all three report files into the case directory."""
    case_dir = store.case.directory
    html_path = safe_join(case_dir, REPORT_HTML)
    text_path = safe_join(case_dir, REPORT_TXT)
    json_path = safe_join(case_dir, REPORT_JSON)
    html_path.write_text(render(data), encoding="utf-8")
    text_path.write_text(render_text(data), encoding="utf-8")
    json_path.write_text(_json_text(data), encoding="utf-8")

    store.metadata.options["report"] = REPORT_HTML
    store.metadata.options["report_text"] = REPORT_TXT
    store.metadata.options["report_json"] = REPORT_JSON
    store.write_metadata()
    return html_path, text_path, json_path


# ------------------------------------------------------------------ builders


def _from_result(ctx: RunContext, result, *, top_n: int) -> ReportData:
    info = result.info
    ips = {c.a_ip for c in result.connections} | {c.b_ip for c in result.connections}
    facts = [
        ("packets", info.packet_count if info.packet_count is not None else "unknown"),
        ("duration", f"{info.duration:.3f} s" if info.duration else "unknown"),
        ("capture size", human_size(info.file_size)),
        ("format", info.file_format_detail or info.capture_format),
        ("hosts", len(ips)),
        ("connections", len(result.connections)),
        ("TCP streams", len(result.streams)),
        ("HTTP requests", getattr(result.http_stats, "requests", 0)),
        ("files recovered", len(result.artifacts)),
        ("findings", len(result.findings)),
        ("reader", result.ctx.reader),
        ("analysis time", f"{result.duration:.2f} s"),
    ]
    search_hits = list(result.case.read("search"))
    findings = [f.to_dict() for f in result.findings]
    # Connections come from memory (one clean run); HTTP exchanges only ever
    # live on disk, which is where the http phase wrote them.
    sections = compute_sections(
        connections=[c.to_dict() for c in result.connections],
        exchanges=list(result.case.read("http")),
        findings=findings,
        top_n=top_n,
    )
    return ReportData(
        case_name=result.case.case.name,
        input_path=info.path,
        input_sha256=result.case.case.input_sha256,
        input_size=info.file_size,
        input_format=info.file_format_detail or info.capture_format,
        status=result.case.case.status,
        created=result.case.case.created,
        generated=utc_now_iso(),
        degraded=list(result.ctx.degraded),
        warnings=list(result.ctx.warnings),
        facts=facts,
        findings=sections.findings,
        protocols=[
            {"name": p.name, "packets": p.packets, "bytes": p.bytes} for p in info.protocols
        ],
        talkers=[
            {"name": e.value, "packets": e.packets, "bytes": e.bytes}
            for e in (info.top_sources or [])
        ],
        streams=[s.to_dict() for s in result.streams],
        artifacts=[a.to_dict() for a in result.artifacts],
        search_hits=search_hits,
        hosts=sections.hosts,
        http_requests=sections.http_requests,
        search_queries=sections.search_queries,
        http_stats=sections.http_stats,
        severity_counts=sections.severity_counts,
        top_n=top_n,
    )


def _from_case(ctx: RunContext, store: CaseStore, *, top_n: int) -> ReportData:
    case = store.case
    options = store.metadata.options or {}
    raw_counts = options.get("protocol_counts")
    protocol_counts: dict[str, int] = {}
    if isinstance(raw_counts, dict):
        for key, value in raw_counts.items():
            protocol_counts[str(key)] = _to_int(value)

    streams = list(store.read("streams"))
    findings = list(store.read("findings"))
    artifacts = list(store.read("files"))
    search_hits = list(store.read("search"))
    connections = list(store.read("connections"))
    exchanges = list(store.read("http"))
    sections = compute_sections(
        connections=connections, exchanges=exchanges, findings=findings, top_n=top_n
    )

    hosts = {row["ip"] for row in sections.hosts}
    facts = [
        ("capture size", human_size(case.input_size)),
        ("format", case.input_format or "unknown"),
        ("hosts", len(hosts)),
        ("connections", len(connections)),
        ("TCP streams", len(streams)),
        ("HTTP requests", sections.http_stats.get("requests", 0)),
        ("files recovered", len(artifacts)),
        ("findings", len(findings)),
        ("analysis time", f"{options.get('pipeline_seconds', '-')} s"),
    ]
    if options.get("max_packets"):
        facts.append(("packet cap", options["max_packets"]))

    protocols = [
        {"name": name, "packets": count, "bytes": None}
        for name, count in sorted(protocol_counts.items(), key=lambda kv: -kv[1])
    ]

    return ReportData(
        case_name=case.name,
        input_path=case.input_path,
        input_sha256=case.input_sha256,
        input_size=case.input_size,
        input_format=case.input_format,
        status=case.status,
        created=case.created,
        generated=utc_now_iso(),
        degraded=_options_str_list(options.get("degraded")),
        warnings=list(case.warnings),
        facts=facts,
        findings=sections.findings,
        protocols=protocols,
        streams=streams,
        artifacts=artifacts,
        search_hits=search_hits,
        hosts=sections.hosts,
        http_requests=sections.http_requests,
        search_queries=sections.search_queries,
        http_stats=sections.http_stats,
        severity_counts=sections.severity_counts,
        top_n=top_n,
    )


def _json_text(data: ReportData) -> str:
    """Serialise the report payload for ``report.json``.

    Deliberately a plain structure rather than a dataclass dump: ``report.json``
    is a stable, documented shape that survives changes to internal models.
    """
    import json

    payload = {
        "case": data.case_name,
        "generated": data.generated,
        "status": data.status,
        "input": {
            "path": data.input_path,
            "sha256": data.input_sha256,
            "size": data.input_size,
            "format": data.input_format,
        },
        "facts": dict(data.facts),
        "warnings": data.warnings,
        "degraded": data.degraded,
        "hosts": data.hosts,
        "findings": data.findings,
        "severity_counts": data.severity_counts,
        "protocols": data.protocols,
        "http": {
            "stats": data.http_stats,
            "requests": data.http_requests,
            "search_queries": data.search_queries,
        },
        "streams": data.streams,
        "artifacts": data.artifacts,
        "search_hits": data.search_hits,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
