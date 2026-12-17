# CTI Enrich

A standalone, defensive IP intelligence enrichment utility for Python 3.10+.

**Input:** a list of IPv4 and/or IPv6 addresses.  
**Output:** one enriched record per unique IP, with source-specific evidence, network context, and an audit manifest.

CTI Enrich downloads publisher datasets in bulk and performs the correlation locally. It does not query individual target addresses, resolve indicator domains, probe remote systems, or attribute activity to a particular actor. No incident-specific configuration is required.

## Quick start

Clone or download this repository, then run:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 cti_enrich.py ips.txt
```

The virtual environment is optional: the tool uses only the Python standard library and has no third-party runtime dependencies.

Example input (`ips.txt`), using addresses reserved for documentation:

```text
192.0.2.10
198.51.100.20
203.0.113.30
2001:db8::42
```

Or provide a CSV with an IP column named `ip`, `ip_address`, or `address` (case-insensitive). Comma and semicolon delimiters are supported for the main input. A headerless one-column list is also accepted. Extra CSV columns are ignored; blank and comment rows are skipped. Invalid addresses cause an error rather than being silently discarded. Duplicate canonical addresses are consolidated, including equivalent IPv6 representations.

The first online run may download substantial datasets. Subsequent runs reuse verified cache snapshots until they exceed the configured retrieval age. The two default outputs are:

- `ips.enriched.csv` — UTF-8 with BOM, one row per unique address, ordered numerically within each IP family.
- `ips.enriched.manifest.json` — source hashes, retrieval timestamps, coverage, settings, output hash, and limitations.

For compressed input filenames, the output basename is derived from the final filename stem.

## Supported data sources

The following IDs are the built-in automatic source adapters. Source availability, publisher terms, authentication requirements and formats can change. Some downloads require an optional credential. The table describes the implemented adapters, not a guarantee of current service availability.

| Source ID | Dataset | Classification | Fields / purpose |
|---|---|---|---|
| `spamhaus4`, `spamhaus6` | [Spamhaus DROP](https://www.spamhaus.org/drop/) | Threat evidence | Matched IPv4/IPv6 prefixes, SBL IDs, RIR |
| `ipsum` | [IPsum](https://github.com/stamparm/ipsum) | Threat evidence | Matched IP, publisher-reported list count |
| `feodo` | [Feodo Tracker](https://feodotracker.abuse.ch/) | Threat evidence | IP blocklist matches |
| `dshield` | [DShield](https://www.dshield.org/) | Threat evidence | Reported network ranges |
| `blocklist_de`, `blocklist_de_apache`, `blocklist_de_ssh` | [blocklist.de](https://www.blocklist.de/) | Threat evidence | General, Apache and SSH lists |
| `cins_army` | [CINS Score](https://cinsscore.com/) | Threat evidence | IP list matches |
| `et_compromised` | [Emerging Threats](https://rules.emergingthreats.net/) | Threat evidence | Compromised-IP list matches |
| `threatfox` | [ThreatFox](https://threatfox.abuse.ch/) | Threat evidence | IP-based IOC IDs, malware labels, threat types, timestamps, confidence, reporters, tags and reference domains |
| `urlhaus` | [URLhaus](https://urlhaus.abuse.ch/) | Threat evidence | IP-literal URL host matches, timestamps, threat labels and reporters |
| `ip2asn` | [IPtoASN](https://iptoasn.com/) | Network context | ASN, AS description, reported country code and address range |
| `aws_ranges` | [AWS IP ranges](https://ip-ranges.amazonaws.com/ip-ranges.json) | Network context | Published prefixes, regions, services and network border groups |
| `bgp4`, `bgp6` | [CAIDA RouteViews prefix-to-AS](https://data.caida.org/datasets/routing/) | Network context | Longest matching observed prefix and origin expression |

There are 16 automatic source IDs: 12 threat-evidence adapters and 4 network-context adapters. Multiple lists from one provider are not independent evidence. IPtoASN country codes and AWS regions are dataset attributes, not precise physical locations. BGP origin information is not proof of the identity of a host's operator.

### Optional authenticated feeds

The ThreatFox and URLhaus automatic export adapters use the environment variable `ABUSECH_AUTH_KEY`. On a Bash shell, read it without placing the literal key in shell history:

```bash
read -rsp "abuse.ch Auth Key: " ABUSECH_AUTH_KEY
echo
export ABUSECH_AUTH_KEY
python3 cti_enrich.py ips.txt
unset ABUSECH_AUTH_KEY
```

Without a key, valid cached snapshots can still be used. Otherwise, authenticated sources are explicitly unavailable. The program does not prompt for a key. Generated download metadata stores the publisher URL template with a placeholder, not the expanded authentication key. Do not commit environment files, credentials, input lists, snapshots or results.

## Usage

### Standard CSV output

```bash
python3 cti_enrich.py ips.txt -o results.csv
```

### JSON Lines or one IP from standard input

```bash
python3 cti_enrich.py ips.txt --output-format jsonl -o results.jsonl

printf '%s\n' '192.0.2.10' |
  python3 cti_enrich.py - --offline --output-format jsonl -o -
```

Progress and summary messages go to stderr when output goes to stdout (`-o -`). To write an audit manifest in that mode, pass `--manifest PATH` explicitly. A tool such as `jq` may be used to process JSONL, but it is not required.

### Cache and update policy

```bash
# Use only previously downloaded automatic snapshots; no network access.
python3 cti_enrich.py ips.txt --offline

# Force refresh; otherwise reuse snapshots fetched within the last 24 hours.
python3 cti_enrich.py ips.txt --refresh

# Override the global age threshold and one source's threshold, in hours.
python3 cti_enrich.py ips.txt --max-age-hours 12 --source-max-age ipsum=6

# Explicitly permit a verified stale snapshot if a refresh fails.
python3 cti_enrich.py ips.txt --stale-if-error

# Abort if any requested automatic feed is unavailable.
python3 cti_enrich.py ips.txt --strict-downloads

# Select a subset of automatic sources.
python3 cti_enrich.py ips.txt --auto-source ipsum --auto-source ip2asn
```

The default persistent cache is `$XDG_CACHE_HOME/cti-enrich`, or `~/.cache/cti-enrich` when that variable is unset. Use `--cache-dir PATH` to choose an alternative. On Linux, a tmpfs directory such as `/dev/shm/cti-enrich` can be used when persistence is not wanted and sufficient memory is available.

Freshness means **time since retrieval**, not the age or validity of individual observations. Offline mode may use stale verified snapshots and labels them accordingly. The default online mode does not fall back to stale snapshots unless explicitly authorized by `--stale-if-error`. Failed, missing or malformed automatic feeds are reported as unavailable; `--strict-downloads` changes that acquisition behavior to fail the run. A feed that is empty or contains only a header is treated as unavailable during download validation, even if a publisher legitimately has no indicators at that moment.

### Reproduce a previous snapshot set

```bash
python3 cti_enrich.py ips.txt --stable-output -o first.csv

python3 cti_enrich.py ips.txt --offline --stable-output \
  --replay-manifest first.manifest.json -o replay.csv
```

Each automatic snapshot is content-addressed by SHA-256 and its local bytes are verified on reuse. The replay mode resolves exact snapshot names and digests from the earlier manifest; it never fetches a replacement. Prior unavailable automatic sources remain unavailable. Add `--strict-downloads` if any unavailable requested source should abort the replay.

Keep the original input, cache snapshot files, source selection, Python version, manual files (if used), and program version for reproducibility. Manual sources must be provided again explicitly. `--stable-output` removes the runtime timestamp from output rows, while the manifest still records when the run occurred. Old automatic snapshots are retained intentionally for replay; there is no automatic cache garbage collection. Do not remove snapshots that you still need to reproduce a result.

To request a historical CAIDA date, use `--bgp-date YYYY-MM-DD`. The adapter selects an available snapshot on that date or one of the three preceding calendar days; it does not claim continuous routing visibility.

### Bring your own local source

Optional local datasets can be used instead of or alongside automatic acquisition. This does not change the requirement for exactly one positional input: the IP list.

```bash
# Correlate a local indicator file only.
python3 cti_enrich.py ips.txt --no-auto --feed example=local-indicators.txt

# Match a local IPsum-format file.
python3 cti_enrich.py ips.txt --no-auto \
  --feed reputation=local-ipsum.txt --feed-format reputation=ipsum

# Load a local, already-normalized per-IP attribute CSV as context.
python3 cti_enrich.py ips.txt --no-auto --attributes context=attributes.csv
```

| Option | Purpose |
|---|---|
| `--feed NAME=PATH` | Local IP/CIDR reputation or behavioral source; repeatable |
| `--feed-format NAME=FORMAT` | Parser for a local feed: `plain`, `spamhaus`, `ipsum`, `dshield` |
| `--report NAME=PATH` | Local report IOC IP/CIDR list |
| `--bgp LABEL=PATH` | Local CAIDA pfx2as snapshot |
| `--attributes LABEL=PATH` | Comma-delimited per-IP CSV with an IP header; joins source-namespaced context, not threat evidence |
| `--threatfox PATH` | Local raw ThreatFox full CSV / single-CSV ZIP |
| `--urlhaus PATH` | Local raw URLhaus recent CSV / single-CSV ZIP |
| `--manifest PATH` | Audit manifest destination |
| `--no-auto` | Disable automatic downloads and use only explicitly provided local data |
| `--help` | Display all supported flags |

For automatic and local parsers, use the expected source-specific formats. For example, a plain local feed contains literal IPs or canonical CIDRs, one per line, and not URLs, hostnames or ports. Optional attribute CSV rows must have unique canonical IP addresses. RIPE RIS, RPKI, RIR delegated statistics, ONYPHE and MODAT are **not** built-in automatic adapters in this version.

## Output and interpretation

The stable core includes:

| Field | Meaning |
|---|---|
| `ip`, `ip_version` | Canonical address and address family |
| `is_global`, `is_private`, `is_loopback`, `is_link_local`, `is_multicast` | Address characteristics reported by Python's `ipaddress` module |
| `public_evidence_status` | `MATCH_REPORTED`, `NO_MATCH_IN_ASSESSED_SOURCES`, or `NOT_ASSESSED` |
| `threat_source_coverage` | Run-level coverage: `ASSESSED`, `PARTIAL`, `UNAVAILABLE`, or `NOT_REQUESTED` |
| `matched_source_count` | Number of matched threat-evidence source labels |
| `matched_sources` | Sorted, pipe-delimited matched threat-evidence source labels |
| `processed_utc` | UTC processing timestamp (blank with `--stable-output`) |

The remaining columns are source-prefixed attributes: for example, `feed_ipsum_list_count`, `network_ip2asn_asn`, `local_bgp_bgp4_prefix`, and `local_threatfox_tags`. They include each source's match status and, where available, the snapshot digest. BGP status is `OBSERVED` or `NOT_OBSERVED_IN_SNAPSHOT`; other assessed sources use `MATCH` or `NO_MATCH_IN_SNAPSHOT`. Unavailable automatic sources use `UNAVAILABLE`, with their source-specific value columns present but blank.

Multiple values are aggregated as sorted, pipe-delimited strings. This is a summary rather than a lossless record-by-record relationship; use the original publisher snapshot when detailed provenance is needed. CSV escapes formula-like string values; JSONL preserves original string values and JSON types. Treat both outputs as untrusted data, not executable instructions.

The manifest contains the program/schema version, Python version, settings, source filenames, SHA-256 digests, record and match counts (where available), automatic source freshness and acquisition outcomes, source availability, summary counts, and the output SHA-256.

**A match is not a verdict.** An IP can be reassigned, shared by many tenants, associated with historical activity, or mentioned incorrectly in a feed. A missing match does not establish safety. Public intelligence cannot by itself establish actual customer traffic, exploit success, operator identity, or campaign attribution. Source counts are neither an independent-source confidence score nor a threat severity ranking.

## Architecture

```mermaid
flowchart TD
    A[Input IP list] --> B[Canonicalize and deduplicate]
    B --> C[Target-only IP index]
    D[Publisher bulk datasets] --> E[Validate and cache by SHA-256]
    E --> F[Source-specific parsers]
    G[Optional local datasets] --> F
    C --> H[Local correlation]
    F --> H
    H --> I[Network context]
    H --> J[Threat evidence]
    I --> K[CSV or JSONL]
    J --> K
    K --> L[Audit manifest]
```

The target index uses sorted integer addresses and exact-match dictionaries, with O(N) memory for N requested IPs. CIDR and range queries use binary search, while host lookups use dictionaries. Source parsers retain matching records and relevant attributes rather than constructing a copy of every network in memory. Some dataset formats, such as AWS ranges JSON, are loaded into memory during parsing.

Outbound automatic acquisition uses fixed publisher bulk endpoints (and CAIDA listings), HTTPS, bounded downloaded file sizes, and a same-host redirect policy. No per-target DNS, HTTP or port probing is performed by the program. The cache records retrieval provenance, not cryptographic authentication of each publisher's original observations. Keep the cache and replay manifests in trusted local storage.

## Development and testing

The main code is documented with docstrings describing its inputs, outputs, errors, and responsibility boundaries.

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile cti_enrich.py
```

Tests build synthetic datasets in temporary directories, validate all 16 automatic adapter paths using a fixture cache, and test local-only operation and replay. They do not contact external publishers or scan targets. Live feed availability and production-scale performance are not established by these tests.

The runtime uses Python 3.10+ syntax and standard-library APIs. This package was validated on Python 3.12; other supported Python versions and operating systems should be covered by downstream CI.

## Responsible use and licensing

Use the tool for defensive research and authorized security operations. Do not automatically block, accuse, or attribute activity solely on the basis of a public-source match. Review each data provider's terms, attribution requirements, rate limits and commercial-use or redistribution restrictions before downloading, using or sharing its datasets or derived data.

This distribution includes no publisher snapshots or private IP lists. A project-level software license has not been selected; the repository maintainer should choose and add a LICENSE before public distribution. External datasets retain their own terms independently of any software license.

Never commit API keys, private investigation inputs, cached snapshots, or enriched outputs. The included `.gitignore` provides a starting point but is not a substitute for reviewing staged changes before publishing.
