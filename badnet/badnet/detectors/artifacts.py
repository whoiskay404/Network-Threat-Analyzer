"""Scan recovered artifacts for indicators, including inside containers.

A recovered file is often where the real indicator lives: the interesting string
is regularly one layer down inside a zip that was transferred over HTTP.  Scanning
only the transport would report the transfer and miss the payload, so
this module opens the containers it recognises and scans their members too.

Every step is bounded.  Recursion depth is capped by
``limits.max_decode_depth``, each member by ``limits.max_decode_size``, total
decompressed output by ``limits.max_decompress_size``, and expansion by
``limits.max_decompress_ratio`` so a decompression bomb cannot exhaust memory.
Nothing is executed, imported or evaluated: archives are read as containers and
their bytes are matched with the same regex set used everywhere else.
"""

from __future__ import annotations

import io
import zipfile
import zlib

from badnet.config import Config
from badnet.detectors.signatures import scan_text
from badnet.models.artifact import Artifact
from badnet.models.finding import Category, Confidence, Finding, Severity
from badnet.signatures import SignatureSet
from badnet.utils.logging import get_logger
from badnet.utils.textutil import safe_text_preview

log = get_logger("detectors.artifacts")

#: Members examined per container.  A zip with a million entries is a denial of
#: service, not an investigation.
MAX_MEMBERS_PER_CONTAINER = 512

#: Bytes pulled from a compressed stream per read, so one corrupt tail does not
#: discard everything already recovered from the head of the stream.
_DECOMPRESS_CHUNK = 64 * 1024

#: Artifact categories worth reporting from file content.
#: ``endpoint`` is deliberately excluded: inside a recovered binary the bytes that
#: look like a path are usually compression noise, and a URI only means something
#: when it was actually requested by a client.
ARTIFACT_SIGNATURE_CATEGORIES = frozenset(
    {"ransomware", "c2", "exploit", "credential", "secret", "metadata"}
)


def scan_artifact(
    path,
    artifact: Artifact,
    *,
    config: Config,
    signatures: SignatureSet,
    depth: int = 0,
) -> list[Finding]:
    """Return findings from one recovered artifact, opening containers as needed."""
    try:
        blob = path.read_bytes()
    except OSError as exc:  # pragma: no cover - unreadable artifact is rare
        log.warning("cannot read artifact %s for scanning: %s", path, exc)
        return []

    budget = config.limits.max_decode_size
    label = artifact.name or artifact.detected_type
    return _scan_blob(
        blob,
        label=label,
        config=config,
        signatures=signatures,
        depth=depth,
        budget=budget,
        origin=artifact,
    )


def _scan_blob(
    blob: bytes,
    *,
    label: str,
    config: Config,
    signatures: SignatureSet,
    depth: int,
    budget: int,
    origin: Artifact,
) -> list[Finding]:
    """Scan one blob, recursing into a container when it is one."""
    if not blob or depth > config.limits.max_decode_depth:
        return []

    findings: list[Finding] = []

    if zipfile.is_zipfile(io.BytesIO(blob)):
        findings.extend(
            _scan_zip(
                blob,
                label=label,
                config=config,
                signatures=signatures,
                depth=depth,
                budget=budget,
                origin=origin,
            )
        )
    elif blob[:2] == b"\x1f\x8b":
        findings.extend(
            _scan_gzip(
                blob,
                label=label,
                config=config,
                signatures=signatures,
                depth=depth,
                budget=budget,
                origin=origin,
            )
        )
    else:
        text = safe_text_preview(blob, max_len=budget)
        findings.extend(
            scan_text(
                text,
                signatures=signatures,
                source=label,
                detector="artifact",
                categories=ARTIFACT_SIGNATURE_CATEGORIES,
            )
        )
    return findings


def _scan_zip(
    blob: bytes,
    *,
    label: str,
    config: Config,
    signatures: SignatureSet,
    depth: int,
    budget: int,
    origin: Artifact,
) -> list[Finding]:
    """Scan the members of a zip, recursing into nested containers."""
    findings: list[Finding] = []
    try:
        archive = zipfile.ZipFile(io.BytesIO(blob))
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        log.debug("not a readable zip after all (%s): %s", label, exc)
        return findings

    remaining = budget
    with archive:
        for index, info in enumerate(archive.infolist()):
            if index >= MAX_MEMBERS_PER_CONTAINER:
                findings.append(
                    _container_note(
                        label,
                        f"archive holds more than {MAX_MEMBERS_PER_CONTAINER} members; "
                        "only the first were scanned",
                    )
                )
                break
            if info.is_dir():
                continue
            # Refuse a member that claims a size beyond the decompression budget
            # before asking the decompressor to produce it.
            if info.file_size > min(config.limits.max_decompress_size, remaining or remaining + 1):
                findings.append(
                    _container_note(
                        f"{label}!{info.filename}",
                        f"member declares {info.file_size} bytes, over the "
                        f"{config.limits.max_decompress_size} byte decode cap; skipped",
                    )
                )
                continue
            try:
                with archive.open(info) as member:
                    data = member.read(config.limits.max_decode_size)
            except (
                zipfile.BadZipFile,
                OSError,
                RuntimeError,
                EOFError,
                ValueError,
                zlib.error,
            ) as exc:
                findings.append(_container_note(f"{label}!{info.filename}", f"unreadable: {exc}"))
                continue

            if not data:
                continue
            remaining -= len(data)
            findings.extend(
                _scan_blob(
                    data,
                    label=f"{label}!{info.filename}",
                    config=config,
                    signatures=signatures,
                    depth=depth + 1,
                    budget=budget,
                    origin=origin,
                )
            )
            if remaining <= 0:
                break
    return findings


def _read_gzip_prefix(blob: bytes, cap: int) -> tuple[bytes, str | None]:
    """Decompress concatenated gzip members up to ``cap`` bytes.

    Returns ``(recovered_bytes, reason_stopped)``, where ``reason_stopped`` is
    ``None`` when the stream ended cleanly.  Members are decoded one at a time
    and input is fed in bounded chunks, so a corrupt or truncated tail keeps
    everything already recovered: in a capture cut short mid-transfer, the bytes
    before the break are exactly where the answer tends to sit.

    ``zlib`` with ``wbits=31`` validates each gzip header, trailer and CRC, so a
    member that does not check out is reported rather than silently accepted.
    """
    data = b""
    pos = 0
    while len(data) <= cap:
        rest = blob[pos:]
        if not rest:
            return data, None
        if rest[:1] == b"\x00":
            # gzip allows zero padding between members.
            rest = rest.lstrip(b"\x00")
            pos = len(blob) - len(rest)
            if not rest:
                return data, None
        if rest[:2] != b"\x1f\x8b":
            # Trailing bytes belong to whatever the carver cut out next to us.
            return data, None

        decomp = zlib.decompressobj(31)
        buf = rest
        try:
            while not decomp.eof:
                if not buf:
                    return data, "Compressed file ended before the end-of-stream marker was reached"
                take = buf[:_DECOMPRESS_CHUNK]
                data += decomp.decompress(take, max(1, cap + 1 - len(data)))
                if len(data) > cap:
                    return data, None
                buf = decomp.unconsumed_tail + buf[len(take) :]
        except zlib.error as exc:
            return data, str(exc)
        pos = len(blob) - len(decomp.unused_data + buf)
    return data, None


def _scan_gzip(
    blob: bytes,
    *,
    label: str,
    config: Config,
    signatures: SignatureSet,
    depth: int,
    budget: int,
    origin: Artifact,
) -> list[Finding]:
    """Scan a gzip member, refusing an expansion beyond the configured ratio."""
    cap = min(config.limits.max_decompress_size, max(1, budget))
    data, failure = _read_gzip_prefix(blob, cap)

    if failure is not None and not data:
        return [_container_note(label, f"gzip member could not be decompressed: {failure}")]

    if len(data) > cap or (
        data and len(data) // max(1, len(blob)) > config.limits.max_decompress_ratio
    ):
        return [
            _container_note(
                label,
                "gzip member expands beyond the configured decompression ratio; "
                "not expanded (possible decompression bomb)",
            )
        ]

    findings: list[Finding] = []
    if failure is not None:
        findings.append(
            _container_note(
                label,
                f"gzip member is truncated or corrupt after {len(data)} decompressed "
                f"bytes ({failure}); only the recovered prefix was scanned",
            )
        )
    findings.extend(
        _scan_blob(
            data,
            label=label,
            config=config,
            signatures=signatures,
            depth=depth + 1,
            budget=budget,
            origin=origin,
        )
    )
    return findings


def _container_note(name: str, detail: str) -> Finding:
    """A non-alarm note about a container that could not be fully scanned."""
    return Finding(
        id="",
        category=Category.METADATA,
        title="Container partially scanned",
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        explanation=detail,
        evidence=name,
        source=name,
        detector="artifact.container",
        tags=["artifact", "container"],
    )
