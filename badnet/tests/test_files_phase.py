"""Tests for the files phase, artifact scanning and reassembly caching.

These cover behaviour that is easy to regress silently: carving boundaries,
container recursion, the safety limits, and the memoisation that keeps a capture
with many streams from launching one ``tshark`` per stream per phase.
"""

from __future__ import annotations

import gzip
import io
import json
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from badnet import TOOL_NAME
from badnet.analyzers.extract import carve
from badnet.cli import app
from badnet.config import Config, ConfigError
from badnet.detectors.artifacts import scan_artifact
from badnet.detectors.signatures import scan_text, suppress_shadowed
from badnet.errors import UsageError
from badnet.integrations.system_tools import BUILTIN_MAGIC, CARVE_MAGIC
from badnet.models.artifact import Artifact, ExtractionMethod
from badnet.models.finding import Category, Confidence, Finding, Severity
from badnet.signatures import load_signatures

runner = CliRunner()

SIG_DIR = Path(__file__).resolve().parent.parent / "signatures"


@pytest.fixture(scope="module")
def signatures():
    return load_signatures(SIG_DIR)


def _zip_blob(members: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, body in members.items():
            archive.writestr(name, body)
    return buf.getvalue()


def _artifact(blob_path: Path, name: str = "sample.bin") -> Artifact:
    return Artifact(
        name=name,
        detected_type="data",
        mime=None,
        size=blob_path.stat().st_size,
        method=ExtractionMethod.MAGIC_CARVE,
        stored_path=blob_path.name,
    )


# --------------------------------------------------------------------------
# Magic table
# --------------------------------------------------------------------------


def test_carve_magic_excludes_weak_start_signatures() -> None:
    """A bare ``MZ``/``BM`` is not evidence of a file on its own.

    These appear constantly as ordinary reassembled bytes.  Carving on them
    produced four phantom ``.exe`` artifacts out of the sample capture.
    """
    weak = {b"MZ", b"BM", b"#!", b"\x30\x82", b"<?xml"}
    carved = {entry.signature for entry in CARVE_MAGIC}
    assert not (weak & carved), f"weak signatures must not drive carving: {weak & carved}"


def test_zip_end_record_is_not_a_carve_start() -> None:
    """``PK\\x05\\x06`` sits at the *end* of an archive, not the start."""
    assert b"PK\x05\x06" not in {entry.signature for entry in CARVE_MAGIC}


def test_builtin_magic_entries_declare_carve_intent() -> None:
    """Every entry states explicitly whether it may start a carved object."""
    for entry in BUILTIN_MAGIC:
        assert isinstance(entry.carve, bool)


# --------------------------------------------------------------------------
# Carving boundaries
# --------------------------------------------------------------------------


def test_plan_objects_absorbs_inner_zip_headers_into_one_archive() -> None:
    """A zip with three members must be carved once, not three times.

    ``PK\\x03\\x04`` (local file header) legitimately appears at the start of
    every member, so naive carving shreds one archive into fragments that are
    individually unopenable.
    """
    blob = _zip_blob({"a.txt": "alpha", "b.txt": "bravo", "c.txt": "charlie"})
    assert blob.count(b"PK\x03\x04") == 3

    artifacts = carve(blob, stream_id=0)
    zips = [a for a in artifacts if (a.detected_type or "").lower().find("zip") != -1]
    assert len(zips) == 1, f"expected one archive, got {len(zips)}"

    start = zips[0].offset or 0
    archive = zipfile.ZipFile(io.BytesIO(blob[start : start + zips[0].size]))
    with archive:
        assert sorted(archive.namelist()) == ["a.txt", "b.txt", "c.txt"]
        assert archive.read("b.txt") == b"bravo"


def test_plan_objects_keeps_objects_after_an_archive() -> None:
    """Carving one archive must not swallow a separate file that follows it."""
    blob = _zip_blob({"a.txt": "alpha"}) + b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
    artifacts = carve(blob, stream_id=0)
    types = " ".join(a.detected_type or "" for a in artifacts)
    assert "Zip" in types and "PNG" in types, types


def test_carve_terminates_on_a_repetitive_blob() -> None:
    """A pathological blob must terminate rather than explode."""
    blob = b"\x89PNG\r\n\x1a\n" * 5000
    artifacts = carve(blob, stream_id=0, max_objects=256)
    assert len(artifacts) <= 256


# --------------------------------------------------------------------------
# Artifact content scanning
# --------------------------------------------------------------------------


def test_scan_artifact_finds_secret_inside_a_zip(tmp_path: Path, signatures) -> None:
    """The headline case: the secret is compressed, so only opening the zip finds it."""
    blob = _zip_blob({"readme.txt": "challenge\nAKIAIOSFODNN7EXAMPLE\n"})
    path = tmp_path / "challenge.zip"
    path.write_bytes(blob)

    findings = scan_artifact(path, _artifact(path), config=Config(), signatures=signatures)
    assert any(f.evidence == "AKIAIOSFODNN7EXAMPLE" for f in findings)
    assert all(f.category is Category.SECRET for f in findings)
    assert any("readme.txt" in f.source for f in findings)


def test_scan_artifact_recurses_into_a_nested_zip(tmp_path: Path, signatures) -> None:
    inner = _zip_blob({"secret.txt": "AKIAABCDEFGHIJKLMNOP"})
    path = tmp_path / "outer.zip"
    path.write_bytes(_zip_blob({"inner.zip": inner}))

    findings = scan_artifact(path, _artifact(path), config=Config(), signatures=signatures)
    assert any(f.evidence == "AKIAABCDEFGHIJKLMNOP" for f in findings)


def test_scan_artifact_reads_gzip_members(tmp_path: Path, signatures) -> None:
    path = tmp_path / "note.gz"
    path.write_bytes(gzip.compress(b"AKIAIOSFODNN7EXAMPLE\n"))

    findings = scan_artifact(path, _artifact(path), config=Config(), signatures=signatures)
    assert any(f.evidence == "AKIAIOSFODNN7EXAMPLE" for f in findings)


def test_scan_artifact_survives_a_corrupt_gzip(tmp_path: Path, signatures) -> None:
    """A gzip that starts with the right magic but holds broken deflate data.

    Capture contents are hostile input: a carved ``\\x1f\\x8b`` run routinely is
    not a real gzip.  The decompressor reports that with ``zlib.error``, which is
    neither ``OSError`` nor ``EOFError`` — it must degrade to a note, not take
    the whole run down with a traceback.
    """
    blob = bytearray(gzip.compress(b"AKIAZZZZZZZZZZZZZZZZ\n" + b"A" * 4096))
    for offset in range(10, 40, 2):  # shred the deflate stream behind the header
        blob[offset] ^= 0xFF
    path = tmp_path / "broken.gz"
    path.write_bytes(bytes(blob))

    findings = scan_artifact(path, _artifact(path), config=Config(), signatures=signatures)
    assert isinstance(findings, list)
    assert any("gzip member" in f.explanation for f in findings)
    assert not any(f.evidence == "AKIAZZZZZZZZZZZZZZZZ" for f in findings)


def test_scan_artifact_keeps_the_readable_prefix_of_a_truncated_gzip(
    tmp_path: Path, signatures
) -> None:
    """When a gzip breaks partway, the bytes before the break are still evidence.

    A truncated or tampered transfer is the normal case in a capture, and the
    flag is usually in the part that arrived intact.
    """
    good = gzip.compress(b"AKIAIOSFODNN7EXAMPLE\n")
    # A second member with a valid gzip header and garbage behind it.
    broken = b"\x1f\x8b\x08\x00" + b"\xff" * 64
    path = tmp_path / "cut.gz"
    path.write_bytes(good + broken)

    findings = scan_artifact(path, _artifact(path), config=Config(), signatures=signatures)
    assert any(f.evidence == "AKIAIOSFODNN7EXAMPLE" for f in findings)
    assert any("truncated or corrupt" in f.explanation for f in findings)


def test_scan_artifact_recovers_the_head_of_a_cut_off_gzip(tmp_path: Path, signatures) -> None:
    """A capture stopped mid-transfer leaves a truncated gzip behind.

    This is the ordinary shape of real traffic: the stream ends before the
    member does.  Whatever arrived intact must still be scanned, and the cut
    must be visible in the findings rather than silent.
    """
    payload = b"AKIAIOSFODNN7EXAMPLE\n" + b"filler " * 4096
    blob = gzip.compress(payload)
    path = tmp_path / "half.gz"
    path.write_bytes(blob[: len(blob) * 2 // 3])

    findings = scan_artifact(path, _artifact(path), config=Config(), signatures=signatures)
    assert any(f.evidence == "AKIAIOSFODNN7EXAMPLE" for f in findings)
    assert any("truncated or corrupt" in f.explanation for f in findings)


def test_scan_artifact_refuses_a_decompression_bomb(tmp_path: Path, signatures) -> None:
    """A highly compressible payload must not be expanded without limit.

    The guard is what keeps a hostile capture from turning into an out-of-memory
    event on the analyst's machine.
    """
    config = Config()
    config.limits.max_decompress_ratio = 5
    path = tmp_path / "bomb.gz"
    path.write_bytes(gzip.compress(b"0" * (8 * 1024 * 1024)))

    findings = scan_artifact(path, _artifact(path), config=config, signatures=signatures)
    assert any("decompression bomb" in f.explanation for f in findings)


def test_scan_artifact_stops_at_the_decode_depth_limit(tmp_path: Path, signatures) -> None:
    """Recursion is bounded, so a zip-in-zip-in-zip... chain terminates."""
    config = Config()
    config.limits.max_decode_depth = 1

    blob = b"AKIAIOSFODNN7EXAMPLE\n"
    for _ in range(4):
        blob = _zip_blob({"layer.zip": blob})
    path = tmp_path / "nested.zip"
    path.write_bytes(blob)

    findings = scan_artifact(path, _artifact(path), config=config, signatures=signatures)
    assert not any(f.evidence == "AKIAIOSFODNN7EXAMPLE" for f in findings)


def test_scan_artifact_skips_an_empty_file(tmp_path: Path, signatures) -> None:
    path = tmp_path / "empty.bin"
    path.write_bytes(b"")
    assert scan_artifact(path, _artifact(path), config=Config(), signatures=signatures) == []


def test_scan_artifact_survives_a_corrupt_archive(tmp_path: Path, signatures) -> None:
    """Truncated bytes must degrade to a note, never raise."""
    blob = _zip_blob({"a.txt": "alpha"})
    path = tmp_path / "broken.zip"
    path.write_bytes(blob[: len(blob) // 2])

    assert isinstance(
        scan_artifact(path, _artifact(path), config=Config(), signatures=signatures), list
    )


def test_scan_artifact_ignores_endpoint_noise_inside_binaries(tmp_path: Path, signatures) -> None:
    """A path-like byte run in a compressed blob is not a requested endpoint."""
    blob = _zip_blob({"junk.bin": "/download/challenge.zip /backup.sql /.git/config"})
    path = tmp_path / "noise.zip"
    path.write_bytes(blob)

    findings = scan_artifact(path, _artifact(path), config=Config(), signatures=signatures)
    assert not [f for f in findings if f.category is Category.ENDPOINT]


def test_scan_artifact_never_executes_content(tmp_path: Path, signatures) -> None:
    """Shell metacharacters in a member are data, not a command.

    This is the safety property the whole tool rests on, so it is worth pinning.
    """
    hostile = "; rm -rf ~ && echo pwned > /tmp/x\n$(id)\n`whoami`\nAKIAIOSFODNN7EXAMPLE"
    path = tmp_path / "hostile.zip"
    path.write_bytes(_zip_blob({"payload.sh": hostile}))

    findings = scan_artifact(path, _artifact(path), config=Config(), signatures=signatures)
    assert any(f.evidence == "AKIAIOSFODNN7EXAMPLE" for f in findings)
    assert not Path("/tmp/x").exists()


# --------------------------------------------------------------------------
# Finding de-duplication
# --------------------------------------------------------------------------


def _finding(
    title: str, evidence: str, *, severity, confidence, category=Category.SECRET
) -> Finding:
    return Finding(
        id="",
        category=category,
        title=title,
        severity=severity,
        confidence=confidence,
        explanation="",
        evidence=evidence,
        source="stream 0",
        detector="test",
    )


def test_suppress_shadowed_drops_the_lower_confidence_duplicate() -> None:
    strong = _finding(
        "Possible AWS access key id",
        "AKIAIOSFODNN7EXAMPLE",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
    )
    weak = _finding(
        "Possible generic secret",
        "AKIAIOSFODNN7EXAMPLE",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
    )

    kept = suppress_shadowed([strong, weak])
    assert [f.title for f in kept] == [strong.title]


def test_suppress_shadowed_keeps_equal_confidence() -> None:
    """Nothing is hidden: a tie means both readings are equally credible."""
    a = _finding("A", "AKIAIOSFODNN7EXAMPLE", severity=Severity.HIGH, confidence=Confidence.HIGH)
    b = _finding("B", "AKIAIOSFODNN7EXAMPLE", severity=Severity.HIGH, confidence=Confidence.HIGH)
    assert len(suppress_shadowed([a, b])) == 2


def test_suppress_shadowed_does_not_cross_sources() -> None:
    """The same token in two different places is two separate observations."""
    strong = _finding(
        "A", "AKIAIOSFODNN7EXAMPLE", severity=Severity.HIGH, confidence=Confidence.HIGH
    )
    weak = _finding(
        "B", "AKIAIOSFODNN7EXAMPLE", severity=Severity.MEDIUM, confidence=Confidence.MEDIUM
    )
    weak.source = "artifact:other.bin"
    assert len(suppress_shadowed([strong, weak])) == 2


def test_scan_text_reports_a_secret_once(signatures) -> None:
    """End to end: the overlapping key patterns must not double-report."""
    findings = scan_text("token AKIAIOSFODNN7EXAMPLE end", signatures=signatures, source="s")
    flags = [f for f in findings if f.evidence == "AKIAIOSFODNN7EXAMPLE"]
    assert len(flags) == 1
    assert flags[0].confidence is Confidence.HIGH


# --------------------------------------------------------------------------
# End-to-end files phase
# --------------------------------------------------------------------------


def test_analyze_writes_files_and_hashes_datasets(committed_sample: Path, tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["analyze", str(committed_sample), "--output-dir", str(tmp_path), "--case", "f", "-q"]
    )
    assert result.exit_code == 0, result.stdout

    case = tmp_path / "f"
    artifacts = [
        json.loads(line) for line in (case / "files" / "files.ndjson").read_text().splitlines()
    ]
    hashes = [
        json.loads(line) for line in (case / "hashes" / "hashes.ndjson").read_text().splitlines()
    ]

    assert artifacts, "expected the sample capture to yield artifacts"
    assert len(hashes) == len(artifacts)
    for record in artifacts:
        assert record["size"] > 0
        assert record["stored_path"] and (case / "files" / record["stored_path"]).is_file()
        assert record["sha256"]


def test_analyze_carves_no_phantom_executables(committed_sample: Path, tmp_path: Path) -> None:
    """The old weak-signature carving invented ``.exe`` files from plain bytes."""
    result = runner.invoke(
        app, ["analyze", str(committed_sample), "--output-dir", str(tmp_path), "--case", "g", "-q"]
    )
    assert result.exit_code == 0, result.stdout

    case = tmp_path / "g"
    artifacts = [
        json.loads(line) for line in (case / "files" / "files.ndjson").read_text().splitlines()
    ]
    assert [
        a for a in artifacts if a["detected_type"] in {"PE32 executable", "DOS executable"}
    ] == []
    assert [a for a in artifacts if a["detected_type"] == "PNG image data"]


def test_analyze_writes_a_valid_recovered_zip(committed_sample: Path, tmp_path: Path) -> None:
    """The carved zip must open: a truncated one would be worse than none."""
    result = runner.invoke(
        app, ["analyze", str(committed_sample), "--output-dir", str(tmp_path), "--case", "z", "-q"]
    )
    assert result.exit_code == 0, result.stdout

    case = tmp_path / "z"
    archives = list((case / "files").glob("*.zip"))
    assert archives, "expected a recovered zip"

    with zipfile.ZipFile(archives[0]) as archive:
        assert archive.testzip() is None
        assert any(b"encrypted" in archive.read(n) for n in archive.namelist())


def test_analyze_reports_the_note_hidden_inside_the_zip(
    committed_sample: Path, tmp_path: Path
) -> None:
    """The payoff: the compressed note is surfaced by the analysis, not just stored."""
    result = runner.invoke(
        app,
        ["analyze", str(committed_sample), "--output-dir", str(tmp_path), "--case", "h", "--json"],
    )
    assert result.exit_code == 0, result.stdout

    case = tmp_path / "h"
    findings = [json.loads(line) for line in (case / "findings.ndjson").read_text().splitlines()]
    hits = [
        f
        for f in findings
        if f["category"] == "ransomware" and f["source"].endswith("HOW_TO_DECRYPT.txt")
    ]
    assert hits, "the compressed note must be surfaced, not merely stored"

    hit = hits[0]
    # It must be persisted in the dataset, not only held in memory.
    assert hit["detector"].startswith("artifact:")
    # Provenance must name the archive *and* the member inside it, so the analyst
    # knows the note came out of the container rather than off the wire.
    assert ".zip!" in hit["source"]
    assert hit["severity"] == "high"


def test_analyze_and_auto_agree_on_case_layout(committed_sample: Path, tmp_path: Path) -> None:
    """Both commands must share one phase default and write one layout."""
    analyze = runner.invoke(
        app,
        [
            "analyze",
            str(committed_sample),
            "--output-dir",
            str(tmp_path / "a"),
            "--case",
            "c",
            "-q",
        ],
    )
    auto = runner.invoke(
        app,
        ["auto", str(committed_sample), "--output-dir", str(tmp_path / "b"), "--case", "c", "-q"],
    )
    assert analyze.exit_code == 0 and auto.exit_code == 0

    def layout(root: Path) -> set[str]:
        return {p.relative_to(root).as_posix() for p in (root / "c").rglob("*") if p.is_file()}

    assert layout(tmp_path / "a") == layout(tmp_path / "b")


@pytest.mark.parametrize("phase", ["dns", "tls"])
def test_reserved_phase_is_a_usage_error_not_a_silent_no_op(
    committed_sample: Path, tmp_path: Path, phase: str
) -> None:
    """Asking for an unimplemented phase must fail loudly, not write an empty file."""
    result = runner.invoke(
        app,
        [
            "analyze",
            str(committed_sample),
            "--output-dir",
            str(tmp_path),
            "--case",
            phase,
            "--phase",
            phase,
        ],
    )
    assert result.exit_code != 0
    assert phase.upper() in result.output.upper()


def test_run_case_rejects_a_reserved_phase(committed_sample: Path) -> None:
    """Phase validation runs before any work is done."""
    from badnet.analyzers.orchestrator import run_case

    with pytest.raises(UsageError):
        run_case(committed_sample, config=Config(), phases=("info", "dns"))


def test_analyze_phase_subset_skips_the_files_phase(committed_sample: Path, tmp_path: Path) -> None:
    """``--phase`` must actually skip work, not just run everything quietly."""
    result = runner.invoke(
        app,
        [
            "analyze",
            str(committed_sample),
            "--output-dir",
            str(tmp_path),
            "--case",
            "s",
            "--phase",
            "info",
            "-q",
        ],
    )
    assert result.exit_code == 0, result.stdout

    case = tmp_path / "s"
    assert (case / "metadata.json").is_file()
    assert not (case / "files" / "files.ndjson").is_file()
    assert not (case / "http" / "http.ndjson").is_file()


# --------------------------------------------------------------------------
# Reassembly caching
# --------------------------------------------------------------------------


def _fake_ctx(tmp_path: Path):
    """A context with no reader dependency, so the cache can be tested directly."""
    from badnet.analyzers.pipeline import PipelineContext

    ctx = PipelineContext(pcap_path=tmp_path / "x.pcap", store=None, config=Config())
    return ctx


def test_read_segments_is_memoised_per_stream(tmp_path: Path, monkeypatch) -> None:
    """Segment reads cost a subprocess launch, so repeats must be free."""
    from badnet.analyzers import tcp

    ctx = _fake_ctx(tmp_path)
    calls: list[int] = []

    def fake(_ctx, stream_id, *, max_bytes):
        calls.append(stream_id)
        return [(1, b"abc", True)]

    monkeypatch.setattr(tcp, "_read_segments_tshark", fake)
    monkeypatch.setattr(tcp.PipelineContext, "has_tshark", lambda self: True, raising=False)

    first = tcp.read_segments(ctx, 3)
    second = tcp.read_segments(ctx, 3)
    assert first is second
    assert calls == [3]


def test_read_segments_caches_per_stream_and_cap(tmp_path: Path, monkeypatch) -> None:
    """A different stream or cap is a different question and must re-read."""
    from badnet.analyzers import tcp

    ctx = _fake_ctx(tmp_path)
    calls: list[tuple[int, int]] = []

    def fake(_ctx, stream_id, *, max_bytes):
        calls.append((stream_id, max_bytes))
        return [(1, b"abc", True)]

    monkeypatch.setattr(tcp, "_read_segments_tshark", fake)
    monkeypatch.setattr(tcp.PipelineContext, "has_tshark", lambda self: True, raising=False)

    tcp.read_segments(ctx, 3)
    tcp.read_segments(ctx, 3, max_bytes=10)
    tcp.read_segments(ctx, 4)
    assert calls == [(3, 32 * 1024 * 1024), (3, 10), (4, 32 * 1024 * 1024)]


def test_reassemble_stream_is_memoised(tmp_path: Path, monkeypatch) -> None:
    """Two phases wanting the same stream must cost one reassembly."""
    from badnet.analyzers import tcp

    ctx = _fake_ctx(tmp_path)
    reads: list[int] = []

    def fake_read(_ctx, stream_id, *, max_bytes):
        reads.append(stream_id)
        return [
            tcp.SegmentRecord(
                1, 0.0, "10.0.0.1", 1234, "10.0.0.2", 80, 1, b"GET / HTTP/1.1\r\n\r\n"
            )
        ]

    monkeypatch.setattr(tcp, "read_segments", fake_read)

    first = tcp.reassemble_stream(ctx, 1)
    second = tcp.reassemble_stream(ctx, 1)
    assert first is second
    assert reads == [1]
    assert b"GET / HTTP/1.1" in first.client_to_server
    # A stream with a hole must report it, so readers know the bytes are inferred.
    assert first.client.missing_bytes == 0


def test_config_rejects_nonsense_limits() -> None:
    """Limits are the safety net; a zero or negative one must not be accepted."""
    config = Config()
    config.limits.max_decode_depth = 0
    with pytest.raises(ConfigError):
        config.validate()


def test_tool_name_is_stable() -> None:
    """Guard against an accidental rename breaking docs and output together."""
    assert TOOL_NAME == "BADNET"
