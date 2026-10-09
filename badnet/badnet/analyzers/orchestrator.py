"""The orchestrator: one entry point that runs the whole passive pipeline.

``badnet auto`` and ``badnet analyze`` both call :func:`run_case`.  Phases run in
a fixed order and each one writes its dataset as it goes, so an interrupted run
still leaves usable data on disk (the case is then marked ``incomplete``).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from badnet.analyzers import extract
from badnet.analyzers import http as http_analyzer
from badnet.analyzers import pcap as pcap_analyzer
from badnet.analyzers import protocols as protocols_analyzer
from badnet.analyzers import tcp as tcp_analyzer
from badnet.analyzers.pipeline import PipelineContext, validate_input
from badnet.config import Config
from badnet.detectors import artifacts as artifact_detector
from badnet.detectors import http as http_detector
from badnet.detectors import ransomware as ransomware_detector
from badnet.errors import AnalysisError, UsageError
from badnet.models.finding import Finding
from badnet.models.pcapinfo import PcapInfo
from badnet.signatures import load_signatures
from badnet.storage.casestore import CaseStore
from badnet.utils.hashing import hash_file
from badnet.utils.logging import get_logger

log = get_logger("orchestrator")

#: Upper bound on streams carved in one run.  Carving is bounded per stream, but
#: the number of streams is a property of the capture, so the total is capped
#: too rather than trusting a hostile file to stay small.
MAX_CARVE_STREAMS = 2000


@dataclass(slots=True)
class CaseResult:
    """Everything a report needs, assembled in memory as bounded samples."""

    case: CaseStore
    ctx: PipelineContext
    info: PcapInfo
    connections: list = field(default_factory=list)
    streams: list = field(default_factory=list)
    artifacts: list = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    dns_stats: object = field(default_factory=dict)
    http_stats: object = field(default_factory=dict)
    dns_top: list[dict] = field(default_factory=list)
    http_top: list[tuple[str, int]] = field(default_factory=list)
    tls_top: list[dict] = field(default_factory=list)
    duration: float = 0.0
    phases: list[dict] = field(default_factory=list)

    @property
    def case_dir(self) -> Path:
        """Directory holding the case output."""
        return self.case.case.directory


#: Phases that are recognised but have no analyser behind them yet.  Asking for
#: one is a configuration mistake, so it is reported rather than silently ignored.
RESERVED_PHASES = ("dns", "tls")


def _reject_unimplemented_phases(phases) -> None:
    """Raise for a reserved-but-unimplemented phase instead of quietly skipping it.

    Silently doing nothing is how a tool convinces a user it checked something it
    never checked, so an unimplemented phase is an error naming what to use.
    """
    unsupported = [name for name in RESERVED_PHASES if name in phases]
    if not unsupported:
        return
    raise UsageError(
        f"phase(s) {', '.join(unsupported)} are not implemented yet",
        hint="run the phases that exist: " + ", ".join(IMPLEMENTED_PHASES),
    )


#: Every phase this build actually runs, in order.
IMPLEMENTED_PHASES: tuple[str, ...] = (
    "info",
    "protocols",
    "connections",
    "streams",
    "http",
    "files",
)


def run_case(
    pcap: Path | str,
    *,
    config: Config,
    case_name: str | None = None,
    output_dir: Path | None = None,
    force: bool = False,
    max_packets: int | None = None,
    keylog: str | Path | None = None,
    progress=None,
    on_case_created=None,
    phases: tuple[str, ...] | None = None,
) -> CaseResult:
    """Analyse *pcap* and populate a case directory.

    Parameters
    ----------
    phases:
        Subset of the pipeline to run.  ``None`` (the default) means every
        implemented phase in :data:`IMPLEMENTED_PHASES`, which is the single
        source of truth for what a full run covers.  ``dns`` and ``tls`` are
        reserved dataset names that are recognised but not yet analysed, so
        asking for them is a usage error rather than a silent no-op.
    on_case_created:
        Called with the case :class:`~pathlib.Path` as soon as the directory
        exists, before any analysis runs.  The CLI uses this to attach a log
        file so ``--debug`` output is captured as evidence from the first packet.

    Returns
    -------
    CaseResult
        Bounded summary used by the reporters.
    """
    started = time.monotonic()
    path, fmt_kind, fmt_detail = validate_input(pcap)
    if phases is None:
        phases = IMPLEMENTED_PHASES
    _reject_unimplemented_phases(phases)

    name = case_name or _default_case_name(path)
    out_dir = Path(output_dir) if output_dir else Path(config.output_dir)

    input_hashes = hash_file(path)
    store = CaseStore.create(
        output_dir=out_dir,
        case_name=name,
        input_path=str(path.resolve()),
        input_sha256=input_hashes.sha256,
        input_size=path.stat().st_size,
        input_format=fmt_detail or fmt_kind,
        force=force,
    )
    if on_case_created is not None:
        on_case_created(store.case.directory)
    store.metadata.tools.externals = {
        "tshark": None,
        "capinfos": None,
        "nmap": None,
    }
    store.metadata.options = {
        "max_packets": max_packets,
        "keylog": str(keylog) if keylog else None,
        "phases": list(phases),
    }
    store.metadata.config_used = config.to_dict()

    ctx = PipelineContext(
        pcap_path=path,
        store=store,
        config=config,
        max_packets=max_packets,
        keylog=keylog,
        progress=progress,
    )
    store.metadata.tools.externals["tshark"] = (
        ctx.tshark_info.tshark_version if ctx.tshark_info else None
    )
    store.metadata.tools.externals["capinfos"] = (
        ctx.tshark_info.capinfos_version if ctx.tshark_info else None
    )
    if ctx.degraded:
        store.metadata.options["degraded"] = list(ctx.degraded)
        for note in ctx.degraded:
            store.warn(note)

    result = CaseResult(
        case=store, ctx=ctx, info=PcapInfo(path=str(path), file_size=0, capture_format=fmt_kind)
    )

    try:
        _run_phases(result, phases, store, fmt_kind=fmt_kind, fmt_detail=fmt_detail)
    except (KeyboardInterrupt, SystemExit):
        # Ctrl-C keeps whatever was already written, but the case must not be
        # left looking complete: partial evidence has to stay visibly partial.
        store.close(status="incomplete")
        log.warning("case %s interrupted; partial results kept and marked incomplete", name)
        raise
    except Exception:
        store.close(status="failed")
        raise

    result.duration = time.monotonic() - started
    store.metadata.options["pipeline_seconds"] = round(result.duration, 3)
    store.close(status="complete")
    log.info("case %s analysed in %.2fs", name, result.duration)
    return result


def _run_phases(
    result: CaseResult,
    phases,
    store: CaseStore,
    *,
    fmt_kind: str,
    fmt_detail: str,
) -> None:
    """Run the pipeline phases in fixed order, writing each dataset as it goes."""
    ctx = result.ctx

    # ------------------------------------------------------------ phase: info
    _record(result, "info")
    if "info" in phases:
        result.info = pcap_analyzer.analyze(ctx)
        for warning in result.info.warnings:
            ctx.warn(warning)
    else:
        result.info = _minimal_info(ctx.pcap_path, fmt_kind, fmt_detail)

    # -------------------------------------------------------- phase: protocols
    _record(result, "protocols")
    if "protocols" in phases:
        summary = protocols_analyzer.analyze(ctx)
        _write_summary(store, result, summary)

    # ----------------------------------------------------- phase: connections
    _record(result, "connections")
    connections: list = []
    streams: list = []
    if "connections" in phases or "streams" in phases:
        connections, streams = tcp_analyzer.analyze(ctx)
        result.connections = connections
        result.streams = streams
        with store.dataset("connections") as writer:
            writer.write_many(connections)
        with store.dataset("streams") as writer:
            writer.write_many(streams)

    # ------------------------------------------------------------ phase: http
    _record(result, "http")
    if "http" in phases:
        _run_http(result, store, streams)

    # ----------------------------------------------------------- phase: files
    _record(result, "files")
    if "files" in phases:
        _run_files(result, store, streams)

    # ------------------------------------------------------ phase: ransomware
    # Name- and behaviour-based ransomware signposts.  Cheap and bounded, so it
    # runs whenever either input it reasons over was collected.
    if {"files", "connections", "streams"} & set(phases):
        _run_ransomware(result, store)


def _run_files(result: CaseResult, store: CaseStore, streams) -> None:
    """Carve recoverable files out of every reassembled TCP stream.

    This is magic-byte carving, not protocol parsing: an object starts at a
    recognised file signature and runs to the next signature or to the end of
    the captured stream, and every artifact records how its boundary was
    decided.  Reassembly results are memoised on the context, so streams already
    read by the HTTP phase are not re-read.
    """
    ctx = result.ctx
    if not streams:
        ctx.warn("files phase requested but no streams were tracked; nothing to carve")
        return

    candidates = list(streams)
    if len(candidates) > MAX_CARVE_STREAMS:
        ctx.warn(
            f"{len(candidates)} TCP streams present; carving the first {MAX_CARVE_STREAMS} "
            "(use --max-packets or a smaller capture to narrow the run)"
        )
        candidates = candidates[:MAX_CARVE_STREAMS]

    max_object = ctx.config.limits.max_artifact_size
    files_dir = result.case_dir / "files"
    artifacts: list = []

    for stream in candidates:
        client = (stream.client_ip, stream.client_port, stream.server_ip, stream.server_port)
        server = (stream.server_ip, stream.server_port, stream.client_ip, stream.client_port)
        try:
            data = tcp_analyzer.reassemble_stream(
                ctx, stream.stream_id, client=client, server=server, max_bytes=max_object
            )
        except AnalysisError as exc:
            # The overwhelming majority of streams are pure ACK chatter with no
            # payload at all; that is normal, not a problem worth reporting.
            log.debug("stream %d not carved: %s", stream.stream_id, exc)
            continue

        for name, blob, direction in (
            ("client_to_server", data.client_to_server, data.client),
            ("server_to_client", data.server_to_client, data.server),
        ):
            if not blob:
                continue
            carved = extract.carve(
                blob,
                stream_id=stream.stream_id,
                direction=name,
                max_object_bytes=max_object,
                missing_bytes=direction.missing_bytes,
            )
            artifacts.extend(
                extract.store(
                    carved,
                    blob,
                    stream_id=stream.stream_id,
                    direction=name,
                    files_dir=files_dir,
                    max_object_bytes=max_object,
                )
            )

    if not artifacts:
        return

    with store.dataset("files") as writer:
        writer.write_many(artifacts)
    with store.dataset("hashes") as writer:
        writer.write_many(
            {
                "name": a.name,
                "size": a.size,
                "md5": a.md5,
                "sha1": a.sha1,
                "sha256": a.sha256,
                "mime": a.mime,
                "detected_type": a.detected_type,
                "method": a.method.value,
                "stream_id": a.stream_id,
                "stored_path": a.stored_path,
            }
            for a in artifacts
        )
    result.artifacts.extend(artifacts)
    store.metadata.options["artifacts"] = {
        "total": len(artifacts),
        "total_bytes": sum(a.size for a in artifacts),
        "truncated": sum(1 for a in artifacts if a.truncated),
    }

    # The interesting string is regularly one layer down inside a transferred
    # archive, so scan what was recovered rather than stopping at the transfer.
    signatures = load_signatures(ctx.config.effective_signature_dir)
    content_findings: list[Finding] = []
    for artifact in artifacts:
        target = result.case_dir / "files" / (artifact.stored_path or artifact.name)
        content_findings.extend(
            artifact_detector.scan_artifact(
                target, artifact, config=ctx.config, signatures=signatures
            )
        )
    if content_findings:
        result.findings.extend(content_findings)
        with store.dataset("findings") as writer:
            writer.write_many(content_findings)
        store.metadata.options["findings_count"] = len(result.findings)
        log.info("artifact content: %d finding(s)", len(content_findings))

    log.info("files: %d artifact(s) carved from %d stream(s)", len(artifacts), len(candidates))


def _run_ransomware(result: CaseResult, store: CaseStore) -> None:
    """Surface ransomware signposts from recovered file names and SMB fan-out.

    The signature set already covers ransom-note *text* when artifact contents are
    scanned; this phase adds the name- and behaviour-level signals that text
    matching cannot see.  Both inputs are always present by the time it runs, so
    it can never invent a finding from an empty dataset.
    """
    findings = ransomware_detector.detect(
        artifacts=result.artifacts,
        connections=result.connections,
    )
    if not findings:
        return
    result.findings.extend(findings)
    with store.dataset("findings") as writer:
        writer.write_many(findings)
    store.metadata.options["findings_count"] = len(result.findings)
    log.info("ransomware: %d signpost finding(s)", len(findings))


def _run_http(result: CaseResult, store: CaseStore, streams) -> None:
    """Parse HTTP exchanges and run the HTTP detectors over them.

    Findings are written to the ``findings`` dataset and kept in memory for the
    reporters.  When a caller runs the ``http`` phase without the ``streams``
    phase there is nothing to reassemble, so the phase records a warning rather
    than silently producing zero results.
    """
    ctx = result.ctx
    if not streams:
        ctx.warn("http phase requested but no streams were tracked; skipping HTTP parsing")
        return

    analysis = http_analyzer.analyze(ctx, streams)
    result.http_stats = analysis.stats
    result.http_top = list(analysis.stats.top_paths)
    with store.dataset("http") as writer:
        writer.write_many(analysis.exchanges)
    for warning in analysis.warnings:
        ctx.warn(warning)

    signatures = load_signatures(ctx.config.effective_signature_dir)
    findings = http_detector.detect(
        analysis.exchanges,
        config=ctx.config,
        signatures=signatures,
    )
    result.findings = findings
    if findings:
        with store.dataset("findings") as writer:
            writer.write_many(findings)
    store.metadata.options["http"] = analysis.stats.to_dict()
    store.metadata.options["findings_count"] = len(findings)
    log.info(
        "http: %d exchange(s), %d finding(s) from %d http stream(s)",
        len(analysis.exchanges),
        len(findings),
        len(streams),
    )


def _record(result: CaseResult, phase: str) -> None:
    result.phases.append({"phase": phase, "started": time.monotonic()})


def _write_summary(store: CaseStore, result: CaseResult, summary) -> None:
    store.metadata.options["protocol_counts"] = summary.present
    for name, count in summary.present.items():
        log.debug("protocol %s: %d packet(s)", name, count)


def _minimal_info(path: Path, kind: str, detail: str) -> PcapInfo:
    from badnet.models.pcapinfo import PcapInfo as _PcapInfo

    return _PcapInfo(
        path=str(path),
        file_size=path.stat().st_size,
        capture_format=kind,
        file_format_detail=detail,
        warnings=["only file-level facts were collected (--fast)"],
    )


def _default_case_name(path: Path) -> str:
    """``<stem>-<short hash>`` so repeated runs of different files never collide."""
    from badnet.utils.filesystem import sanitize_filename
    from badnet.utils.hashing import short_hash

    stem = sanitize_filename(path.stem, fallback="capture")[:60]
    return f"{stem}-{short_hash(str(path.resolve()), 8)}"
