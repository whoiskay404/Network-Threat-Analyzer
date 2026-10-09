"""Ransomware signpost detectors: notes, encryption extensions and SMB staging.

Ransomware leaves fingerprints that are visible without decrypting anything: a
ransom note dropped over a share, a mass of files rewritten with an unfamiliar
extension, or one workstation suddenly opening SMB sessions to many peers.  Each
of those is reported here as *interesting* - the reason and the measured values
are spelled out so an investigator can decide, exactly as every other BADNET
detector does.

Nothing here executes a recovered file.  Notes are matched by name against the
signature set's ``ransomware`` patterns when their contents are scanned by the
artifacts phase; this module only reasons about names, sizes and connection
fan-out, all of which are cheap and bounded.
"""

from __future__ import annotations

from pathlib import PurePosixPath

from badnet.models.artifact import Artifact
from badnet.models.connection import Connection
from badnet.models.finding import Category, Confidence, Finding, Severity
from badnet.utils.logging import get_logger

log = get_logger("detectors.ransomware")

#: Filename fragments that ransomware families use for their notes.  Matching is
#: substring-based because operators vary the wording and the extension freely.
RANSOM_NOTE_MARKERS: frozenset[str] = frozenset(
    {
        "how_to_decrypt",
        "how-to-decrypt",
        "decrypt_instructions",
        "decrypt-instructions",
        "decrypt_info",
        "decrypt-info",
        "recover_files",
        "recover-files",
        "restore_files",
        "restore-files",
        "ransom_note",
        "ransom-note",
        "ransomnote",
        "readme_for_decrypt",
        "unlock_instructions",
        "unlock-instructions",
        "help_decrypt",
        "help-decrypt",
        "your_files_are_encrypted",
        "files_encrypted",
        "!readme!",
        "_readme",
    }
)

#: Extensions strongly associated with ransomware encryption routines.  Kept
#: deliberately short: a common extension such as ``.enc`` alone is not enough to
#: name a family, but it is worth surfacing once a note has also been seen.
RANSOMWARE_EXTENSIONS: frozenset[str] = frozenset(
    {
        "locked",
        "locky",
        "ryuk",
        "zepto",
        "cerber",
        "phobos",
        "dharma",
        "conti",
        "lockbit",
        "maze",
        "revil",
        "sodinokibi",
        "djvu",
        "stop",
        "encrypted",
        "crypt",
        "wncry",
        "wcry",
    }
)

#: Ports that carry SMB/CIFS.  Ransomware that spreads across a LAN moves over one
#: of these, so a single host fanning out to many peers is the shape to surface.
SMB_PORTS: frozenset[int] = frozenset({139, 445})

#: Distinct SMB peers a single source must contact before the fan-out heuristic
#: fires.  Low by design - the finding is a prompt to look, not a verdict.
SMB_FANOUT_MIN_PEERS = 5


def detect(
    *,
    artifacts: list[Artifact] | None = None,
    connections: list[Connection] | None = None,
    max_findings: int = 5000,
) -> list[Finding]:
    """Return ransomware-signpost findings for the run's artifacts and connections."""
    findings: list[Finding] = []
    findings.extend(detect_artifacts(artifacts or []))
    findings.extend(detect_connections(connections or []))
    return _dedupe(findings[:max_findings])


def detect_artifacts(artifacts: list[Artifact]) -> list[Finding]:
    """Flag recovered files whose names look like ransom notes or encrypted output."""
    findings: list[Finding] = []
    for artifact in artifacts:
        for candidate in _names(artifact):
            lowered = candidate.lower()
            if any(marker in lowered for marker in RANSOM_NOTE_MARKERS):
                findings.append(_note_finding(artifact, candidate))
            extension = _extension(lowered)
            if extension and extension in RANSOMWARE_EXTENSIONS:
                findings.append(_extension_finding(artifact, candidate, extension))
    return findings


def detect_connections(connections: list[Connection]) -> list[Finding]:
    """Flag one source opening SMB sessions to an unusual number of peers.

    This is the lateral-spread shape ransomware uses on a flat network.  It is a
    heuristic, so it reports the exact peer count and the threshold rather than
    asserting an infection.
    """
    peers: dict[str, set[str]] = {}
    for connection in connections:
        if connection.server_port not in SMB_PORTS:
            continue
        client = connection.client_ip
        if not client:
            continue
        peers.setdefault(client, set()).add(connection.server_ip)

    findings: list[Finding] = []
    for client, hosts in sorted(peers.items()):
        if len(hosts) < SMB_FANOUT_MIN_PEERS:
            continue
        sample = ", ".join(sorted(hosts)[:5])
        more = f" (+{len(hosts) - 5} more)" if len(hosts) > 5 else ""
        findings.append(
            Finding(
                id="",
                category=Category.RANSOMWARE,
                title="Possible SMB fan-out from one host (ransomware staging heuristic)",
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                explanation=(
                    f"{client} opened SMB sessions to {len(hosts)} distinct hosts, at or "
                    f"above the {SMB_FANOUT_MIN_PEERS}-peer heuristic threshold. Broad SMB "
                    "fan-out is how some ransomware spreads across a network, but it is also "
                    "normal for file servers and management tools, so treat this as a prompt "
                    "to review the host rather than as an infection."
                ),
                evidence=f"client={client} smb_peers={len(hosts)}: {sample}{more}",
                source=f"host {client}",
                detector="ransomware.smb_fanout",
                tags=["ransomware", "smb", "lateral-movement", "heuristic"],
            )
        )
    return findings


def _names(artifact: Artifact) -> list[str]:
    """Every name an artifact is known by, most informative first."""
    names: list[str] = []
    for candidate in (artifact.original_name, artifact.name):
        if candidate and candidate not in names:
            names.append(candidate)
    return names


def _extension(lowered_name: str) -> str:
    """The final extension of *lowered_name*, without the dot."""
    return PurePosixPath(lowered_name.replace("\\", "/")).suffix.lstrip(".").lower()


def _note_finding(artifact: Artifact, name: str) -> Finding:
    return Finding(
        id="",
        category=Category.RANSOMWARE,
        title="File name resembles a ransomware note",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        explanation=(
            f"the recovered file {name!r} matches a known ransom-note name pattern. "
            "Ransom notes are dropped alongside encrypted files to explain how to pay; "
            "the file itself was not executed, and the pattern match alone does not prove "
            "an infection."
        ),
        evidence=name,
        source=artifact.stored_path or artifact.name,
        related=[f"stream:{artifact.stream_id}"] if artifact.stream_id is not None else [],
        detector="ransomware.note_name",
        tags=["ransomware", "ransom-note", "artifact"],
    )


def _extension_finding(artifact: Artifact, name: str, extension: str) -> Finding:
    return Finding(
        id="",
        category=Category.RANSOMWARE,
        title="File extension is associated with ransomware encryption",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        explanation=(
            f"the recovered file {name!r} ends with {'.' + extension!r}, an extension used "
            "by known ransomware families when they rewrite files. A single unfamiliar "
            "extension is weak evidence on its own; it matters most when a note or many "
            "renamed files are also present."
        ),
        evidence=name,
        source=artifact.stored_path or artifact.name,
        related=[f"stream:{artifact.stream_id}"] if artifact.stream_id is not None else [],
        detector="ransomware.extension",
        tags=["ransomware", "encrypted-extension", "artifact"],
    )


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Collapse findings sharing a deterministic id, keeping the first."""
    seen: set[str] = set()
    out: list[Finding] = []
    for finding in findings:
        if finding.id in seen:
            continue
        seen.add(finding.id)
        out.append(finding)
    return out
