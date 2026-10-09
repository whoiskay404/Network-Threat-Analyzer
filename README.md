# BADNET — Network Threat Analyzer

Passive network threat-hunting and forensics for authorised incident response
and lab captures.

BADNET reads a `.pcap`/`.pcapng` file and tells you what is in it: who talked to
whom, which streams are interesting, and where the threat indicators, secrets and
credentials are. It never touches the network — no packets are sent, nothing is
executed from the capture, and every byte of capture content is treated as
untrusted hostile input.

> **Authorisation only.** Analyse systems you own or have explicit written
> permission to test.

---

## Status

BADNET is functionally complete for its scope: every command documented below
exists and works. The table separates what runs today from what is still
reserved.

### Working now

| Area | What BADNET actually does today |
| --- | --- |
| `info` | File facts, capture timing, protocol hierarchy, top talkers and ports |
| `analyze` | Builds a case directory: capture facts, connections, TCP streams, HTTP exchanges, recovered files and findings |
| `auto` | Runs the pipeline, then prints an investigation summary, ranked findings and copy-pasteable follow-ups |
| `stream` | Lists TCP streams, or dumps and previews one by `--id`; `--carve` recovers objects from it |
| `trace` | Packet-level view of one capture or stream, with `--follow` to stream a TCP conversation as ASCII |
| `search` | Regex or literal sweep across every reassembled TCP stream, recorded as a dataset |
| `report` | Self-contained offline `report.html` (and `report.json`) rebuilt from an existing case |
| `config` | Prints the effective configuration, or writes a documented YAML template |
| `doctor` | Reports every dependency, its version, and what degrades without it |
| `version` | Prints the version (`--json` supported) |
| TCP reassembly | Full in-order reconstruction of both directions of every TCP stream, with correct client/server orientation even when the capture starts mid-stream |
| HTTP analysis | Requests, responses, headers, cookies and auth; finds cleartext credentials, internal hostnames and indicators |
| File recovery | Magic-based carving of both directions of every stream, ZIP-aware so an archive is recovered whole rather than shredded per member |
| Container scanning | Recovered files are opened (ZIP and gzip, recursively) and their contents scanned, so a note or secret compressed inside an archive is reported |
| Ransomware detection | A dedicated detector over HTTP bodies, recovered artifacts and SMB flow behaviour: ransom-note wording, payment demands, Tor payment portals, encryption extensions and SMB fan-out |
| Signatures | 3 YAML files, 66 regex patterns (ransomware, C2, exfiltration, lateral movement, exploit, credential, secret, endpoint, metadata), all validated and compiled at load |
| Case storage | Append-only NDJSON plus `metadata.json`. No SQLite anywhere |

### Not implemented yet

| Planned | Notes |
| --- | --- |
| `dns` phase | `dns.ndjson` is a reserved dataset name. Requesting it explicitly is a usage error, not a silent no-op |
| `tls` phase | Same as `dns`: reserved, and rejected if requested |
| Nmap integration | The `nmap/` directory is created and `nmap` is detected by `doctor`, but BADNET runs no scan. It stays passive |
| Protocol-aware HTTP body extraction | Files are recovered by carving streams, not by walking `Content-Disposition` or response bodies. A `.sql` or `.txt` body with no recognisable header is only found if `search` matches inside it |

### Choosing what runs

`analyze` runs every implemented phase by default. Use `--phase` (repeatable) to
narrow or skip work:

```console
$ badnet analyze capture.pcap --phase info            # fast overview, no carving
$ badnet analyze capture.pcap --phase http --phase files
```

Asking for a reserved or misspelled phase fails with the list of valid names
rather than quietly doing nothing.

---

## Requirements

**Required**

- Python 3.12 or newer
- [TShark](https://www.wireshark.org/) (`tshark` + `capinfos`) — the fast reader.
  BADNET also resolves TShark in the standard Wireshark install directories, so
  it works on Windows without `C:\Program Files\Wireshark` being on `PATH`.
- Python packages: `typer`, `rich`, `scapy`, `PyYAML`, `Jinja2`, `cryptography`

**Optional — every one degrades gracefully**

| Component | If missing |
| --- | --- |
| `nmap` | No service probing. BADNET stays passive, so it is detected but never run |
| `file(1)` | File-type detection falls back to BADNET's built-in table |
| `strings(1)` | Falls back to BADNET's built-in scanner (same output, slower) |
| `python-magic` | Falls back to `file(1)`, then to the built-in table |
| `xxd` | Hex dumping falls back to `tshark` |
| `tcpdump` | Not required by any command |

Run `badnet doctor` at any time to see what is present and what you lose without it.

```console
$ badnet doctor
+--------------------------------------+
| BADNET  v2.0.0  Network Threat Analyzer |
+--------- environment check ----------+

component    status    version        notes
python       FOUND     3.12.10
typer        FOUND     0.27.2
rich         FOUND     15.0.0
scapy        FOUND     2.7.0
cryptography FOUND     50.0.2
python-magic NOT FOUND -              file type detection falls back to the
                                      file(1) binary and then BADNET's built-in
                                      table
tshark       FOUND     tshark 4.6.8
capinfos     FOUND     capinfos 4.6.8
nmap         FOUND     nmap 7.80
file         FOUND     file 5.48
strings      NOT FOUND -              string extraction uses BADNET's built-in
                                      scanner (same output, slower on large
                                      files)
tcpdump      NOT FOUND -              no raw packet triage helper; not required
                                      for any command
xxd          FOUND     -
```

`badnet doctor --json` gives the same data as JSON with keys `badnet`,
`requirements`, `reader` and `capable`.

---

## Install

```console
$ git clone <this repository> badnet
$ cd badnet
$ python -m venv .venv
```

**Windows (PowerShell)**

```console
$ .venv\Scripts\Activate.ps1
$ pip install -e ".[dev]"
```

**Linux / macOS**

```console
$ source .venv/bin/activate
$ pip install -e ".[dev]"
```

Verify the install:

```console
$ badnet doctor
$ badnet version
BADNET 2.0.0
```

The console script is `badnet`. Without installing you can run
`python -m badnet ...` from the repository root.

---

## Command reference

Every command accepts the same global options, so you can combine them freely.

| Option | Default | Effect |
| --- | --- | --- |
| `--output-dir DIR` | `output` | Where case directories are created |
| `--case NAME` | `<file stem>-<hash>` | Case name |
| `--force` | off | Re-analyse into an existing case. **Appends**; never deletes evidence |
| `--max-packets N` | all | Stop after N packets |
| `--verbose`, `-v` | off | Show unredacted secrets and INFO logs |
| `--no-color` | off | Disable colour (also honours the `NO_COLOR` env var) |
| `--quiet`, `-q` | off | Warnings and errors only |
| `--debug` | off | Full tracebacks plus a log file in the case's `logs/` |
| `--config FILE` | none | Load a YAML config |
| `--json` | off | Machine-readable JSON on stdout, no banner or progress |
| `--limit N` | `50` | Maximum rows displayed in tables |
| `--help`, `-h` | | Help for the command |

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Error (bad input, failed analysis) |
| `2` | Usage error (bad flags, invalid config) |
| `3` | Missing required dependency |
| `130` | Interrupted; partial results kept and the case marked incomplete |

Each command below lists **what** it does, **why** you would reach for it, its
command-specific options, and examples. A useful order for a new capture:

```console
$ badnet doctor                       # 1. Is the toolchain healthy (tshark)?
$ badnet info capture.pcap            # 2. Read-only overview: what is in the file?
$ badnet auto capture.pcap            # 3. Full analysis + ranked findings + next steps
$ badnet trace capture.pcap --stream 0 --follow   # 4. Read-only zoom into a conversation
$ badnet report output/capture-<hash> # 5. Share a self-contained HTML write-up
```

Step 3 creates the case directory that step 5 re-renders; steps 2 and 4 (`info`,
`trace`) are read-only and write nothing. A report can always be re-rendered
later without re-running the analysis.

### `badnet doctor`

**What:** Checks the environment and reports every dependency, its version, and
what degrades if it is missing. No capture needed.

**Why:** The first command to run in a new environment. BADNET degrades
gracefully — a missing `tshark` silently switches to the Scapy fallback reader,
and `file(1)`/`strings(1)` fall back to built-in implementations. `doctor` makes
those silent differences visible, so a run is never interpreted as more thorough
than it actually was.

```console
$ badnet doctor            # human-readable table of components and notes
$ badnet doctor --json     # {"badnet": ..., "requirements": ..., "reader": ..., "capable": ...}
```

No command-specific options; only the global set.

### `badnet info CAPTURE`

**What:** File facts, capture timing, protocol hierarchy, top talkers and ports.

**Why:** A read-only first look at an unknown capture. It answers "should I even
analyse this?" and steers the next command: what protocols dominate, who talks to
whom, whether it is tiny or truncated. It **creates no case directory and writes
nothing to disk**, so it is safe to run on any capture, including one you are not
yet sure you own.

```console
$ badnet info examples/sample.pcap
$ badnet info examples/sample.pcap --json
$ badnet info examples/sample.pcap --max-packets 1000   # sample a huge file
```

Command-specific options:

| Option | Meaning |
| --- | --- |
| `capture` (positional) | Capture file to inspect |
| `--max-packets N` | Only the first N packets (capinfos whole-file facts are suppressed so the numbers stay consistent) |

`--json` returns `info`, `protocols`, `malformed_packets`, `reader`, `degraded`.

```console
$ badnet info examples/sample.pcap
+--------------------------------------+
| BADNET  v2.0.0  Network Threat Analyzer |
+------------ sample.pcap -------------+

----------------------------------- Capture -----------------------------------
file          examples\sample.pcap
size          26.8 KiB
format        classic pcap, little-endian
link type     ether
snaplen       65535
packets       217
first packet  2026-01-01 12:00:00.020000 UTC
last packet   2026-01-01 12:00:09.160000 UTC
duration      9.14 s
avg rate      23.7 pkt/s
malformed     0 packet(s)
reader        tshark
computed by   tshark, capinfos

--------------------- Protocols  (only protocols present) ---------------------
protocol packets
IPv4     210
UDP      132
DNS      131
TCP      77
HTTP     16
FTP      9
TLS      4
DHCP     1

--------------------------------- Top talkers ---------------------------------
sources
value          packets
10.10.10.50        116
10.10.10.1          61
93.184.216.34       26
198.51.100.7         6
0.0.0.0              1
destinations
value           packets
10.10.10.50           93
10.10.10.1            70
93.184.216.34         33
198.51.100.7          12
ports
value  packets
53         131
80          26
...
```

### `badnet analyze CAPTURE`

**What:** Runs the full passive pipeline and writes a case directory:
connections, TCP streams, HTTP exchanges, recovered files, hashes and findings.

**Why:** The evidence-producing command. `analyze` is for when the result must be
replayed, re-ranked, searched and cited later — every row lands as grep-able
NDJSON in a stable, versioned case directory (see _The case directory_ below).
Nothing on the network is touched and nothing from the capture is executed.

Every implemented phase runs by default: `info`, `protocols`, `connections`,
`streams`, `http`, `files`. Use `--phase` (repeatable) to narrow or skip work.

```console
$ badnet analyze examples/sample.pcap
╭──────────────────────────────────────╮
│ BADNET  v2.0.0  Network Threat Analyzer │
╰────────── sample-516a10a3 ───────────╯

──────────────────────────────── What happened ─────────────────────────────────
capture        examples/sample.pcap
size           26.8 KiB
format         classic pcap, little-endian
packets        217
connections    79
streams        7
HTTP requests  10
artifacts      2
findings       34
reader         tshark
elapsed        4.4s

───────────────────────────────── Case output ──────────────────────────────────
  output/sample-516a10a3
  summary: summary.txt   metadata: metadata.json   data: *.ndjson
```

```console
$ badnet analyze examples/sample.pcap --phase info    # fast overview, no carving
$ badnet analyze examples/sample.pcap --phase http --phase files
```

Command-specific options:

| Option | Meaning |
| --- | --- |
| `capture` (positional) | Capture file to analyse |
| `--phase NAME` | Run only these phases (repeatable). Valid: `info`, `protocols`, `connections`, `streams`, `http`, `files`. A reserved (`dns`, `tls`) or unknown name fails with the valid list rather than silently doing nothing |

`analyze` and `auto` share one phase default, so both always write the same case
layout for the same capture.

### `badnet auto CAPTURE`

**What:** Runs the same pipeline as `analyze`, then prints a full investigation
summary with findings ranked for defensive triage and copy-pasteable follow-up
commands.

**Why:** The "what happened here?" command. Where `analyze` answers "what is in
here?", `auto` answers "which of it matters first?" — it ranks findings by
action-worthiness (ransomware → C2 → exfiltration → lateral movement → exploit →
credentials → secrets → scans → context) and prints concrete next commands, so a
first-time analyst gets both the findings and the playbook in one run.

Writes the same case directory as `analyze`, so nothing is lost by using it.

```console
$ badnet auto examples/sample.pcap
╭──────────────────────────────────────╮
│ BADNET  v2.0.0  Network Threat Analyzer │
╰────────── sample-516a10a3 ───────────╯

────────────────────────────── What happened ───────────────────────────────
capture           26.8 KiB classic pcap, little-endian
packets           217
duration          9.14 s
hosts seen        6
connections       79
TCP streams       7
HTTP requests     10
files recovered   2
hashed artifacts  2
reader            tshark

───────────────────────────── Threat findings  (34) ────────────────────────────
     category    title              sev     evidence           source
[!]  ransomware  Possible           high    Your files have    stream 0 response
                 ransomware note            been encrypted     200
                 text
[!]  ransomware  Possible           high    Your files have    stream1_server_t…
                 ransomware note            been encrypted
                 text
[!]  ransomware  Possible           high    Decrypt            stream 0 response
                 decryption                 instructions       200
                 instructions
[!]  ransomware  Possible ransom    high    Send bitcoin       stream 0 response
                 payment demand                                200
[!]  ransomware  Possible           high    portal             stream 0 response
                 ransomware                 xyzxyzxyzxyz1234.  200
                 payment portal             onion
[!]  c2          Possible           high    Meterpreter        stream 0 request
                 offensive-tool                                GET /gate.php
                 user agent
[!]  secret      Possible AWS       high    AKIAIOSFODNN7EXAM  stream 0 response
                 access key id              PLE                200
...
```

> Two of those findings are the interesting ones. The same ransom note was never
> sent in the clear over the encrypted stream — it arrived compressed inside a zip
> on stream 1. BADNET carved the archive, opened it, and scanned its members, so
> the note is reported with its full provenance (`...zip!HOW_TO_DECRYPT.txt`)
> rather than being missed or left for you to find by hand. And the ransomware
> detector correlates the note wording with the payment demand and the Tor portal
> so the story holds together instead of arriving as unrelated matches.

Findings are ranked with ransomware first, then C2, exfiltration, lateral
movement, exploits, credentials and secrets, so the highest-signal rows are at
the top of the table.

> Every follow-up suggestion is a real, runnable command. Each is printed on a
> single line so it can be copied and pasted whole — a wrapped path would fail
> when actually executed. `auto` only suggests commands that exist and files
> that were really produced by the run.

Like `analyze`, it also writes the readable reports (`report.html`,
`report.txt`, `report.json`) into the case, so one `auto` run produces the full
triage record. No command-specific options beyond the global set.

### `badnet config [TEMPLATE_PATH]`

**What:** With no argument, prints the effective configuration (all layers
merged). With a path, writes a fully documented YAML template there.

**Why:** "Which limits are actually in effect?" — defaults, user config, project
config, `--config` and CLI flags all merge (see _Configuration_ below). `config`
shows the merged result and gives you a commented template to start editing
instead of guessing key names. Secrets are never printed here.

```console
$ badnet config                       # show what is in effect
$ badnet config badnet.yaml           # write a template you can edit
$ badnet config --json                # machine-readable
```

`TEMPLATE_PATH` is **positional**, not `--template`.

### `badnet version`

**What:** Prints the installed version.

**Why:** Reports, `metadata.json` and `auto` output all carry the version; this
is how you confirm which one is on `PATH` before trusting a case's provenance
fields.

```console
$ badnet version
BADNET 2.0.0
$ badnet version --json
{
  "badnet": "2.0.0"
}
```

### `badnet stream CAPTURE`

**What:** Lists every TCP stream, or dumps one by `--id`. A dump writes the
reassembled bytes into the case `streams/` directory and, with `--carve`,
recovers embedded files by magic bytes into `files/`.

**Why:** Streams are the conversation units. After `analyze` names an interesting
stream, `stream` reads the actual bytes — a ransom note in the clear, an
exfiltrated file, a `POST` body — either as text or as a hex dump, and `--carve`
pulls embedded objects out whole (ZIP-aware, so archives are recovered intact
rather than shredded per member).

```console
$ badnet stream capture.pcap                     # list streams
$ badnet stream capture.pcap --id 0 --carve     # dump stream 0 and recover files
$ badnet stream capture.pcap --id 1 --direction s2c --hex
```

| Option | Meaning |
| --- | --- |
| `--id N` | Dump this stream instead of listing |
| `--direction` | `c2s`, `s2c` or `both` (default) |
| `--carve` | Also carve embedded files into `files/` |
| `--hex` | Hex dump instead of a text preview |

Stream reassembly is memoised per case, so dumping a stream that `analyze` has
already read costs no extra `tshark` invocation.

### `badnet trace CAPTURE`

**What:** A packet-level view of a capture or a subset of it — frame number,
time, endpoints, flags, length and the dissector's one-line info — in order.
`--follow` renders one whole TCP stream as readable ASCII text. Like `info`, it
is read-only and creates no case directory.

**Why:** Where `stream` shows a finished conversation, `trace` shows the timing
and mechanics: when each packet arrived, retransmissions/SYN-ACK/RST flags, and
exactly which payload belongs to which frame. It is the command for confirming a
timing hypothesis ("beacon every 60 s?", "connect-back on this port?") and for
reading a single exchange line by line afterwards.

```console
$ badnet trace capture.pcap                    # every packet
$ badnet trace capture.pcap --host 10.10.10.50 --limit 20
$ badnet trace capture.pcap --port 80 --proto tcp
$ badnet trace capture.pcap --stream 0 --payload
$ badnet trace capture.pcap --stream 0 --follow
```

| Option | Meaning |
| --- | --- |
| `--stream N` | Only packets in this TCP stream |
| `--host IP` | Only packets to/from this IPv4 or IPv6 address |
| `--port P` | Only packets on this TCP/UDP port |
| `--proto PROTO` | Only `tcp` or `udp` packets |
| `--follow` | Follow one TCP stream as text (requires `--stream`) |
| `--payload` | Show a bounded payload preview for each packet |

Filters combine with logical AND. `--host` takes a literal address — IPs are the
packet-level truth and there is no name resolution in a display filter
(`--limit` bounds the rows instead). `--follow` reads both directions so the
request/response exchange reads naturally left to right. `trace` requires
`tshark`; there is no Scapy fallback for packet-level detail.

### `badnet search TARGET`

**What:** Sweeps every reassembled TCP stream for a regex or literal pattern and
records the hits. `TARGET` may be a capture **or an existing case directory** —
pointing at a case reuses it instead of re-reading the capture.

**Why:** The "prove it" command. Once `analyze`/`auto` raise a lead, `search`
finds every occurrence of the exact secret, key header, hostname or credential
across all streams, pinned to stream, direction, byte offset and surrounding
context — evidence you can grep and cite, not a passing glance.

```console
$ badnet search capture.pcap --regex 'password|token|AKIA[0-9A-Z]{16}'
$ badnet search output/sample-516a10a3 --literal 'BEGIN PRIVATE KEY'
$ badnet search capture.pcap --regex 'admin' -i --max-hits 20
```

| Option | Meaning |
| --- | --- |
| `target` (positional) | Capture file or an existing case directory |
| `--regex PATTERN`, `-e` | Pattern to search for (required) |
| `--literal`, `-F` | Treat `--regex` as literal text (safest for hostile input) |
| `--ignore-case`, `-i` | Case-insensitive match |
| `--max-hits N` | Stop after N matches |

Hits are written to `search.ndjson` with the stream, direction, byte offset and
surrounding context.

> `--literal` bypasses the regex engine entirely. Because capture content is
> hostile input, prefer it whenever the text you want is known exactly; a
> pathological pattern can still be slow to match, and `limits.regex_timeout_ms`
> bounds the total matching time.

### `badnet report TARGET`

**What:** Writes a self-contained `report.html` (plus `report.txt` and
`report.json`) into the case. Like `search`, it rebuilds from an existing case
when given a directory.

**Why:** The shareable write-up. `analyze` and `auto` already write reports; this
command re-renders them from an existing case directory without re-analysing —
useful for tuning `--top`, or for producing a fresh report after the case's
datasets were extended by `search`. The HTML is fully self-contained (no
external scripts, styles, fonts or images), so a case analysed on one machine
can be copied to an air-gapped one and read there with nothing loaded from the
network.

```console
$ badnet report output/sample-516a10a3
$ badnet report capture.pcap --top 50
```

| Option | Meaning |
| --- | --- |
| `target` (positional) | Capture file or an existing case directory |
| `--top N` | Maximum rows shown per section |

---

## What the results actually contain

### The case directory

```
output/sample-516a10a3/
├── metadata.json           run provenance, tool versions, config, dataset stats
├── summary.txt             the text summary shown above
├── connections.ndjson      one row per connection (5-tuple)
├── findings.ndjson         one row per finding, from HTTP *and* recovered files
├── search.ndjson           one row per pattern hit (written by `search`)
├── streams/
│   └── streams.ndjson      one row per TCP stream
├── http/
│   └── http.ndjson         one row per request/response exchange
├── files/
│   ├── files.ndjson        one row per recovered artifact, with hashes
│   ├── stream1_..._77.png  the recovered files themselves
│   └── stream1_..._9e.zip
├── hashes/
│   └── hashes.ndjson       one row per artifact digest (MD5/SHA-1/SHA-256)
├── dns/
│   └── dns.ndjson          (empty — reserved phase)
├── tls/
│   └── tls.ndjson          (empty — reserved phase)
├── nmap/
│   └── nmap.ndjson         (empty — BADNET is passive)
└── logs/
    └── badnet.log             written only with --debug
```

The directory skeleton is created up front so the case layout is stable and
predictable even while a dataset is still empty. BADNET reserves 12 dataset
names — `packets`, `connections`, `dns`, `http`, `tls`, `streams`, `files`,
`hashes`, `findings`, `search`, `extracted` (on disk as `files/strings.ndjson`)
and `nmap` — of which a full run writes `connections`, `streams`, `http`,
`files`, `hashes` and `findings`, and `search` fills `search.ndjson`. `dns`, `tls`
and `nmap` stay empty; `packets` and `extracted` are populated only by phases
that are not part of the default run.

Recovery is bounded on purpose. Carving stops after `MAX_CARVE_STREAMS` (2000)
streams, objects longer than `limits.max_artifact_size` are stored truncated with
`truncated=true`, and every archive is opened with member-count, depth, byte and
compression-ratio caps, so a hostile capture cannot exhaust memory or disk.

### NDJSON format

One JSON object per line, UTF-8, `\n`-terminated, streamed rather than loaded
into memory. `grep` and `jq` work directly on them.

`connections.ndjson` — 23 fields per row:

```json
{"proto": "TCP", "a_ip": "10.10.10.50", "a_port": 49152, "b_ip": "93.184.216.34", "b_port": 80,
 "client_ip": "10.10.10.50", "client_port": 49152, "server_ip": "93.184.216.34", "server_port": 80,
 "packets": 16, "bytes": 2417,
 "a_to_b_packets": 9, "a_to_b_bytes": 1214, "b_to_a_packets": 7, "b_to_a_bytes": 1203,
 "first_seen": 1767268802.214104, "last_seen": 1767268802.227303, "duration": 0.0132,
 "stream_id": 0, "protocols": "eth:ethertype:ip:tcp:http:data-text-lines",
 "interesting_port": true, "service": "http", "tcp_flags_seen": ["0x0002", "0x0010", "..."]}
```

`a_ip`/`a_port` and `b_ip`/`b_port` are address-order stable. `client_*` and
`server_*` are resolved from the SYN; when no SYN is present they fall back to
the ephemeral-port side.

`service` is a real service name — `http`, `https`, `ftp`, `smb`, `dns`, `http-proxy`
— taken from the port→service table in `signatures/interesting_ports.yaml`. When
the port is not in that table it falls back to the most specific real dissector
layer, and finally to the transport name (`TCP`/`UDP`). It is deliberately *not*
the last entry of `protocols`, because that stack ends in payload dissectors such
as `data-text-lines`, which would label every web connection with an internal
tshark name.

`streams/streams.ndjson` — 20 fields per row:

```json
{"stream_id": 0, "proto": "TCP",
 "client_ip": "10.10.10.50", "client_port": 49152, "server_ip": "93.184.216.34", "server_port": 80,
 "client": "10.10.10.50:49152", "server": "93.184.216.34:80",
 "packets": 16, "bytes": 2417, "first_seen": 1767268802.214104, "last_seen": 1767268802.227303,
 "duration": 0.0132, "app_protocol": "http",
 "protocols": "eth:ethertype:ip:tcp:http:data-text-lines",
 "tcp_flags": ["0x0002", "0x0012", "0x0010", "0x0018", "0x0011"],
 "has_syn": true, "has_fin": true, "has_rst": true, "interesting_port": true}
```

`app_protocol` is a short label (`http`, `ftp`, `tls`) for sorting and filtering.
`protocols` is the full dissector layer stack, which is what tshark actually
reported — note that a stack may end in something like `data-text-lines`, which
is a real dissector name and not a protocol BADNET invented.

### `metadata.json`

```json
{
  "schema": "badnet/metadata/2.0",
  "analysis_started": "2026-10-02T11:50:32Z",
  "analysis_finished": "2026-10-02T11:50:36Z",
  "case": {
    "name": "sample-516a10a3",
    "input_path": "...\\examples\\sample.pcap",
    "input_sha256": "559f9938efd654267d477ee4798a01b43df4e29f04f93c9bc698082f13e597fc",
    "input_size": 27447,
    "input_format": "classic pcap, little-endian",
    "created": "2026-10-02T11:50:32Z",
    "status": "complete",
    "warnings": [],
    "notes": []
  },
  "tools": {
    "badnet": "2.0.0",
    "python": "3.12.10",
    "platform": "Windows 11 (AMD64)",
    "externals": { "tshark": "TShark (Wireshark) 4.6.8 ...", "capinfos": "..." }
  },
  "command_line": ["...\\__main__.py", "analyze", "examples\\sample.pcap"],
  "config": { "output_dir": "output", "interesting_ports": [21, 22, ...], ... },
  "options": {
    "max_packets": null,
    "keylog": null,
    "phases": ["info", "protocols", "connections", "streams"],
    "protocol_counts": { "IPv4": 210, "UDP": 132, "DNS": 131, "TCP": 77, "HTTP": 16, "FTP": 9, "TLS": 4, "DHCP": 1 },
    "pipeline_seconds": 3.937,
    "summary": "summary.txt"
  },
  "datasets": {
    "connections": { "rows": 79, "bytes": 41080 },
    "streams":     { "rows": 7,  "bytes": 3773 }
  },
  "runs": [ { "run": 1, "started": "...", "finished": "...", "status": "complete", "rows_before": {...} } ],
  "environment": { "cwd": "...", "argv0": "..." }
}
```

The SHA-256 of the input capture is recorded so a case can always be tied back
to the exact bytes that produced it.

### Case directories are append-only

Re-analysing with `--force` **appends**. Rows from earlier runs are never
rewritten or removed, because they are evidence:

```console
$ badnet analyze examples/sample.pcap --case force-test
...
connections    79
streams        7
...

$ badnet analyze examples/sample.pcap --case force-test --force
...
connections    79      # the printed counters are for THIS run only
streams        7
...

$ python -c "import json; m=json.load(open('output/force-test/metadata.json')); \
print(m['datasets']['connections']['rows'], m['datasets']['streams']['rows'])"
158 14            # cumulative: two runs are already on disk
```

`metadata.json` gains a `runs[]` entry per run, each recording `rows_before`, so
you can still tell which rows came from which run. `case.created` keeps the
*original* creation time. Because datasets accumulate, `metadata.json`'s
`datasets` counts are cumulative — the `connections`/`streams` counters printed
by `analyze` and `auto` are for the current run only.

---

## Configuration

Precedence, lowest to highest:

```
built-in defaults  <  ~/.config/badnet/config.yaml  <  ./badnet.yaml  <  --config FILE  <  CLI flags
```

Write a fully commented template and edit it:

```console
$ badnet config badnet.yaml
```

Then use it with either `--config badnet.yaml` or by naming the file
`badnet.yaml` in the working directory.

Sections and what they control:

| Section | Controls |
| --- | --- |
| `output_dir` | Where cases are written |
| `interesting_ports` | Ports highlighted in connection/stream tables |
| `interesting_endpoints` | URI substrings worth a second look (case-insensitive) |
| `interesting_extensions` | File extensions worth extracting |
| `dns` | Tunnelling thresholds: `min_queries`, `high_unique_ratio`, `long_label_len`, `high_entropy`, `encoded_label_ratio`, `min_query_rate` |
| `limits` | Safety caps: `max_artifact_size`, `max_body_preview`, `max_strings_bytes`, `max_strings_count`, `max_decode_depth`, `max_decompress_ratio`, `max_preview_bytes`, `regex_timeout_ms` |
| `output` | `top_n`, `default_limit`, `include_banner`, `max_findings_shown`, `redact_secrets` |
| `signature_dir` | Where YAML signature files are loaded from |
| `use_libmagic`, `run_nmap_scripts`, `nmap_authorized`, `nmap_default_profile` | Optional tool behaviour |

An unusual port is **not** treated as evidence of anything. `interesting_ports`
only controls visual highlighting; BADNET never claims a port is malicious
because it is unusual.

Secrets are redacted in output by default. `--verbose` (or
`output.redact_secrets: false`) shows them in full — only do that on a capture
you already trust.

---

## Signatures

Three YAML files ship in `signatures/`:

| File | Contents |
| --- | --- |
| `threat_patterns.yaml` | Ransomware, C2, exfiltration, lateral movement, exploit, credential, secret, endpoint and metadata indicators |
| `secrets.yaml` | Credentials, API keys, tokens, private key headers |
| `interesting_ports.yaml` | Port/service reference data |

All 66 patterns are compiled and validated at load time; an invalid regex or a
duplicate ID fails immediately with a clear message rather than silently
matching nothing. Point `signature_dir` at your own directory to extend or
replace them. The ransomware detector adds flow-level logic on top of the
patterns: a single host writing to many SMB peers is read as possible
ransomware fan-out, with the same hedged wording as every other finding.

---

## Safety model

Capture contents are untrusted input. BADNET is built so that a hostile `.pcap`
cannot hurt you:

- **Never executed.** Extracted content is written to disk as data. Nothing is
  imported, `eval`'d, or run as a command.
- **No shell.** Every external tool is invoked with an argument list and
  `shell=False`.
- **Bounded everything.** Subprocess output, artifact size, decompression ratio,
  regex execution time and string counts all have hard caps.
- **Bounded recursion.** Decode depth is capped, and decompression is checked
  against a maximum expansion ratio so a decompression bomb cannot exhaust
  memory or disk.
- **Path containment.** Every output path is resolved and verified to stay
  inside the case directory, so a crafted filename cannot escape it.
- **Bounded streaming.** NDJSON is written and read row by row. No command
  loads a whole capture into memory.
- **Permissions.** On platforms that support it, case directories and files are
  hardened after creation.
- **Interrupts are survivable.** `Ctrl-C` keeps partial results, marks the case
  incomplete, and exits `130`. A truncated final NDJSON line is tolerated on
  read.

---

## Sample capture

`examples/sample.pcap` is 100% synthetic — generated by
`tools/make_sample_pcap.py`, containing no real traffic and no real
credentials. It exists so you can see what output looks like before pointing
BADNET at anything of your own.

It is fully deterministic: regenerating it produces byte-identical output
(SHA-256 `559f9938efd654267d477ee4798a01b43df4e29f04f93c9bc698082f13e597fc`),
and a test asserts that.

It contains 217 packets across 7 TCP streams and tells a fictional incident
story: a ransomware note with a payment demand and a Tor portal, a C2 callback,
an exploit attempt, credential theft, a leaked AWS key, FTP with credentials,
TLS, DNS, DHCP and an SMB2 handshake, along with DNS-tunnelling-like traffic and
malformed packets.

```console
$ badnet info examples/sample.pcap
$ badnet analyze examples/sample.pcap --case demo
$ badnet auto examples/sample.pcap --case demo --force
$ badnet trace examples/sample.pcap --stream 0 --follow

$ # regenerate it yourself
$ python tools/make_sample_pcap.py examples/sample.pcap
```

---

## Development

```console
$ pip install -e ".[dev]"

$ .venv\Scripts\python.exe -m pytest tests -q
190 passed

$ .venv\Scripts\python.exe -m ruff check .
All checks passed!

$ .venv\Scripts\python.exe -m ruff format --check .
73 files already formatted

$ .venv\Scripts\python.exe -m mypy badnet
Success: no issues found in 62 source files
```

The test suite runs the real pipeline over a freshly generated capture. It does
not mock tshark, so a tshark upgrade that invalidates a field name fails the
suite rather than breaking silently.

Source layout:

| Path | Contents |
| --- | --- |
| `badnet/cli.py` | Typer commands, global options, error handling |
| `badnet/commands/` | One module per command |
| `badnet/analyzers/` | Pipeline: pcap facts, protocols, TCP tracking, orchestrator |
| `badnet/integrations/` | tshark, capinfos, external tool detection, doctor |
| `badnet/models/` | Dataclasses for every record type written to a case |
| `badnet/storage/` | Case directory layout, append-only NDJSON writer |
| `badnet/reporting/` | Rich console rendering |
| `badnet/utils/` | Subprocess safety, hashing, path safety, redaction, logging |
| `badnet/parsing/` | Capture format sniffing, Scapy fallback reader |
| `tools/` | Sample generator |

---

## Troubleshooting

**`tshark is not installed`** — BADNET looks in the standard Wireshark install
directories as well as `PATH`. On Windows, confirm with
`badnet doctor`; if it still reports NOT FOUND, set `tshark_path` in your config
or add Wireshark to `PATH`.

**`case 'x' already exists`** — expected. Choose another `--case`, or pass
`--force` to re-analyse into it. `--force` appends; it does not delete.

**`--max-packets must be at least 1`** — the flag takes a positive integer.

**Capture shows fewer packets than expected with `--max-packets`** — expected.
capinfos facts that describe the whole file are suppressed in this mode, so the
counts stay consistent with what was actually scanned.

**`strings`/`tcpdump` NOT FOUND** — both are optional. See
[Requirements](#requirements).

**`--debug` produced no log file** — the log is written to
`<case>/logs/badnet.log` and can only start once the case directory exists. If
the run failed during input validation there is no case and therefore no log
file; the traceback went to stderr instead.

---

## Licence

MIT. See [LICENSE](LICENSE).

All capture data belongs to whoever captured it. BADNET is a passive reader; the
legal and ethical responsibility for analysing a network is yours.