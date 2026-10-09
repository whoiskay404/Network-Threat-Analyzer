# BADNET

Passive network threat-hunting and forensics CLI for authorised incident
response and lab captures. Give it a `.pcap` or `.pcapng`; it tells you what is
inside and which traffic warrants a closer look: ransomware staging, C2
beaconing, data exfiltration, lateral movement and credential theft.

**Authorised targets only.** Analyse systems you own or have written permission to test.

```console
$ badnet info capture.pcap        # quick look, writes nothing
$ badnet analyze capture.pcap     # full report into ./output/
$ badnet auto capture.pcap        # same analysis, plus ranked findings
```

---

## Install on Kali Linux

### 1. System tools

```console
$ sudo apt update
$ sudo apt install -y tshark nmap file binutils python3-venv python3-pip
```

`tshark` is the only one that really matters. While installing, apt asks:

> Should non-superusers be able to capture packets? **YES**

Pick **YES** if offered — it costs nothing, and avoids `Permission denied` if you
later point BADNET at a live interface. Reading a PCAP file never needs capture
privileges either way, so answering NO is not fatal.

`binutils` provides `strings`, `file` provides `file`, and `nmap` is optional.

### 2. BADNET itself

Kali marks system Python as externally managed (PEP 668), so `pip install`
against `/usr/bin/python3` fails with `error: externally-managed-environment`.
Use a virtualenv:

```console
$ cd badnet
$ python3 -m venv .venv
$ source .venv/bin/activate
$ pip install --upgrade pip
$ pip install -e .
```

Your prompt should change to `(.venv)`. If it did not, run
`source .venv/bin/activate` again — forgetting this is the most common cause of
`badnet: command not found`.

### 3. Check it

```console
$ badnet version
BADNET 2.0.0

$ badnet doctor
```

`doctor` lists every dependency with its version and what you lose without it.
You are fine if `tshark`, `nmap`, `file`, `strings` and `python` all show FOUND.
Everything marked NOT FOUND is optional and degrades gracefully.

### 4. Optional: libmagic

Only improves file-type detection. Skip it if you like.

```console
$ sudo apt install -y libmagic1
$ pip install python-magic
$ badnet doctor        # python-magic should now show FOUND
```

---

## Everyday use

Put the capture somewhere you own. Incident captures often arrive as a zip:

```console
$ mkdir -p ~/work && cd ~/work
$ unzip challenge.zip          # often the pcap is inside
$ ls -la                       # find it: capture.pcap, traffic.pcap, *.pcapng
```

### Look before you analyse

```console
$ badnet info capture.pcap
```

Reads only, writes nothing. Prints file size, packet count, time span, protocol
breakdown, and top talkers:

```
----------------------------------- Capture -----------------------------------
file          capture.pcap
size          25.5 KiB
format        classic pcap, little-endian
packets       217
duration      9.109 s
malformed     0 packet(s)
reader        tshark

--------------------- Protocols  (only protocols present) ---------------------
protocol packets
TCP      77
HTTP     16
DNS      131

--------------------------------- Top talkers ---------------------------------
sources
value          packets
10.10.10.50        116
```

### Full analysis

```console
$ badnet analyze capture.pcap
```

Writes a case directory to `./output/<name>-<hash>/` and prints a summary:

```
-------------------------------- What happened --------------------------------
capture      capture.pcap
packets      217
connections  79
streams      7
http         10 request(s), 10 response(s)
findings     34
reader       tshark
elapsed      3.6s

--------------------------------- Case output ---------------------------------
  output/capture-516a10a3
  read   : report.html   grep: report.txt   summary: summary.txt   metadata: metadata.json   data: *.ndjson
```

Then read the interesting parts:

```console
$ cd output/capture-516a10a3

$ less report.html             # the full report: hosts, HTTP, findings, files
$ grep '^FINDING' report.txt   # one line per finding
$ grep '^HOST' report.txt      # every IP and what it did
$ grep '^QUERY' report.txt     # search terms seen on the wire
$ cat summary.txt              # the same numbers as plain text
$ head -2 connections.ndjson   # who talked to whom
$ head -2 streams/streams.ndjson  # TCP conversations
```

Both are NDJSON: one JSON object per line, so ordinary tools work.

```console
$ # every FTP connection, readable
$ grep '"proto": "TCP"' connections.ndjson | grep '"service": "ftp"'

$ # conversations on interesting ports
$ grep -E '"(service|server_port)": "(http|https|ftp|ssh)"' connections.ndjson

$ # pretty-print one stream
$ head -1 streams/streams.ndjson | python3 -m json.tool
```

### One-shot summary

```console
$ badnet auto capture.pcap
```

Runs the same analysis, then prints a ranked findings list and prints follow-up
commands you can paste straight into the shell. Best starting point when you have
no idea where to begin.

### Read the HTTP traffic

`analyze`, `auto` and `report` parse HTTP/1.x out of the HTTP-labelled TCP
streams and run the YAML signature set over every request and response. Parsed
exchanges go to `http/http.ndjson` (method, URI, headers, a bounded body preview,
and the paired response) and every finding goes to `findings.ndjson`:
ransomware/exploit strings, credentials, `Authorization` headers, secrets,
configured endpoints and interesting file extensions. Secrets stay masked in the
terminal unless you pass `--verbose`.

```console
$ badnet auto capture.pcap
...
$ cat output/capture-516a10a3/findings.ndjson             # every finding
$ grep -iE 'encrypt|ransom' output/capture-516a10a3/report.txt
```

### Inspect and carve a stream

```console
$ badnet stream capture.pcap                 # list streams
$ badnet stream capture.pcap --id 0          # dump stream 0 (both directions)
$ badnet stream capture.pcap --id 0 --carve  # also carve embedded files
```

A dump writes the reassembled bytes to `streams/` and, with `--carve`, recovers
embedded files by magic bytes into `files/`, recording their hashes. `--hex`
shows a hex dump instead of a text preview, and `--direction c2s|s2c` picks one
side.

### Sweep for a pattern

```console
$ badnet search capture.pcap --regex 'password|token|BEGIN .*PRIVATE KEY'
$ badnet search capture.pcap --literal -i -e 'meterpreter'
$ badnet search output/capture-516a10a3 --regex 'password|token'   # reuse a case
```

Searches reassembled TCP payload and records every hit (offset, direction,
context) in `search.ndjson`. Offsets refer to the reassembled stream, so a hole
left by a lost packet shifts later offsets. `--literal` (`-F`) skips the regex
engine entirely and is the safe choice for hostile input; patterns with nested
quantifiers are refused before they run.

### Offline reports

Every `analyze`, `auto` and `report` run writes three readable artefacts at the
root of the case directory:

| File | Read it with | What it answers |
| --- | --- | --- |
| `report.html` | a browser or `less` | the full picture: hosts, protocols, HTTP, search queries, findings, streams, files |
| `report.txt` | `grep` | the same content as keyword records — `HOST`, `HTTP`, `QUERY`, `FINDING`, `STREAM`, `FILE` |
| `report.json` | scripts | the structured report for tooling |

```console
$ badnet report capture.pcap                  # analyse, then write the reports
$ badnet report output/capture-516a10a3       # rebuild from an existing case

$ grep '^FINDING' output/capture-516a10a3/report.txt   # every finding, one line each
$ grep -A2 '=== HOSTS ===' output/capture-516a10a3/report.txt
```

`report.html` is fully self-contained — no scripts, styles or images load from
the network — and every value taken from the capture is HTML-escaped, so a
capture containing `<script>` renders as text, never as markup. `report.txt`
carries no markup at all: values with spaces are quoted so each record stays on
one greppable line.

### Common flags

Available on every command — put them **after** the subcommand, e.g.
`badnet info --json capture.pcap`. (`badnet --json info capture.pcap` will *not*
work; use `badnet info --help` for the per-command list.)

| Flag | Use it for |
| --- | --- |
| `--case NAME` | Name the case yourself |
| `--force` | Re-analyse into an existing case (**appends**, never deletes) |
| `--max-packets N` | Quick pass over the first N packets of a huge capture |
| `--json` | Machine-readable output, no colours or banner |
| `--limit N` | Show more or fewer table rows (defaults to 50) |
| `--no-color` | Plain text, for piping to a file |
| `--quiet` / `-q` | Errors only |
| `--debug` | Tracebacks plus a log at `<case>/logs/badnet.log` |
| `--config FILE` | Load a YAML config |

Common invocations:

```console
$ badnet info big.pcap --max-packets 5000      # fast recon
$ badnet analyze big.pcap --case first-look    # named case
$ badnet auto big.pcap --max-packets 50000     # triage a huge capture
$ badnet info capture.pcap --json > info.json  # save for scripting
```

---

## Re-running without losing work

Re-running the same case refuses to overwrite:

```console
$ badnet analyze capture.pcap
error: case 'capture-516a10a3' already exists at output/capture-516a10a3
hint: choose another --case name, or pass --force to analyse again into it
```

Use `--force`. It **appends** — earlier rows are never removed, because they are
evidence. `metadata.json` records each run, so you can still tell them apart.

---

## Configuration

```console
$ badnet config                       # show what is in effect
$ badnet config badnet.yaml           # write an editable template
```

Edit `badnet.yaml` in your working directory and BADNET picks it up
automatically, or pass `--config path/to/file.yaml`.

Useful knobs:

| Key | Controls |
| --- | --- |
| `output_dir` | Where cases are written |
| `interesting_ports` | Ports highlighted in tables |
| `interesting_endpoints` | URI paths worth a look (`/admin`, `/.env`, `/backup`…) |
| `interesting_extensions` | URI file types worth a look (`.sql`, `.zip`, `.key`…) |
| `dns` | DNS-tunnelling detection thresholds |
| `limits` | Caps on artifact size, decompression, regex time |
| `output.redact_secrets` | `false` shows passwords and tokens in full |

Precedence: defaults → `~/.config/badnet/config.yaml` → `./badnet.yaml` →
`--config FILE` → command flags.

Secrets are redacted by default. Add `--verbose` to see raw values when you need
them on a capture you trust.

---

## What works today and what does not

**Works today:** capture facts and timing, protocol breakdown, top talkers,
connection table, TCP stream table, TCP reassembly in both directions with
correct client/server orientation, YAML signature loading (ransomware, C2,
exfiltration, lateral-movement, exploit, credential and secret patterns),
`doctor`, append-only case storage, stream dumping and magic-byte carving
(`stream`), packet-level tracing (`trace`), regex/literal search across
reassembled payload (`search`), a self-contained offline `report.html`
(`report`), and an HTTP/1.x parser over reassembled streams with an HTTP
detector that populates `findings.ndjson`, with bounded body previews,
gzip/deflate and chunked decoding, plus a ransomware-specific detector over
HTTP, artifacts and flow behaviour.

**Not yet:** the `dns` and `tls` analyzers and their detector rules (their case
subdirectories are created but stay empty), and nmap integration — BADNET stays
passive. Files are recovered by magic-byte carving rather than by walking
`Content-Disposition`, so a bare response body is found only through `search`.

Every follow-up `auto` prints is runnable as-is; it only points at commands and
files that exist.

No SQLite. Cases are plain NDJSON plus `metadata.json`, so you can read them with
any tool.

---

## Safety

Capture contents are treated as hostile input and are never executed, imported or
evaluated — only written to disk as data. All external tools run without a shell,
with bounded output and timeouts, and every generated path is checked to stay
inside the case directory.

`Ctrl-C` keeps partial results, marks the case incomplete, and exits `130`.

---

## Try it without a real capture

A synthetic sample ships in `examples/sample.pcap` — no real traffic, no real
credentials:

```console
$ badnet info examples/sample.pcap
$ badnet analyze examples/sample.pcap --case demo
$ badnet auto examples/sample.pcap --case demo --force   # ranked threat findings
$ badnet trace examples/sample.pcap --stream 0           # packet-level trace
$ badnet stream examples/sample.pcap --case demo --force --id 0
$ badnet search examples/sample.pcap --case demo --force -e 'password|token'
$ badnet report examples/sample.pcap --case demo --force
```

217 packets, 7 TCP streams: HTTP, FTP with credentials, TLS, SMB2, DNS, DHCP.
Regenerating it produces identical bytes.

---

## Troubleshooting

**`badnet: command not found`** — the virtualenv is not active. Run
`source /path/to/badnet/.venv/bin/activate`, or call
`/path/to/badnet/.venv/bin/badnet` directly.

**`error: externally-managed-environment`** — you installed into system Python.
Create and activate a virtualenv (step 2), then `pip install -e .`.

**`no packet reader available`** — no tshark and no scapy.
`sudo apt install tshark` and re-check with `badnet doctor`.

**tshark shows NOT FOUND but is installed** — confirm with
`which tshark`. If it is somewhere odd, set `tshark_path: /full/path/to/tshark`
in your config.

**`error: input file not found`** — check the path and that you unzipped the
challenge. `ls` to confirm the exact filename, including `.pcap` vs `.pcapng`.

**`error: permission denied` on the capture** — you unzipped as root earlier.
Fix ownership rather than reaching for sudo:
`sudo chown -R "$USER":"$USER" ~/work`

**`--force` seems to duplicate rows** — that is intentional; rows accumulate and
`metadata.json` lists each run. Use a fresh `--case` if you want a clean count.

**Output looks empty or truncated** — tables default to 50 rows. Widen them
with `--limit 200`, and add `--verbose` for INFO logging. If the capture itself
was cut short, check for a `--max-packets` you set earlier; the flag rejects `0`
with `--max-packets must be at least 1`.

**Tables wrap badly in a narrow terminal** — widen the window or use
`--no-color` and `--json`.

**Non-ASCII characters show as `?`** — your locale is `C`/`POSIX`, so the
terminal cannot render the text. BADNET still completes, replacing what it
cannot encode. To see it properly: `export LANG=C.UTF-8`.

**Exit codes:** `0` success, `1` error, `2` bad flags or config, `3` missing
dependency, `130` interrupted.

---

## Development

```console
$ source .venv/bin/activate
$ pip install -e ".[dev]"

$ pytest -q
190 passed

$ ruff check .
All checks passed!

$ ruff format --check .
73 files already formatted

$ mypy badnet
Success: no issues found in 62 source files
```

Tests run the real pipeline against a freshly generated capture, so a tshark
upgrade that breaks a field name fails the suite instead of failing silently.

MIT licensed. See [LICENSE](LICENSE).