# CTI Enrich

Version 4.0.0 — a standalone, defensive IP intelligence enrichment utility for Python 3.10+. The default engine uses persistent SQLite indexes.

**Input:** a list of IPv4 and/or IPv6 addresses.  
**Output:** one enriched record per unique IP, with source-specific evidence, network context, and an audit manifest.

CTI Enrich downloads publisher datasets in bulk and performs the correlation locally. It does not query individual target addresses, resolve indicator domains, probe remote systems, or attribute activity to a particular actor. No incident-specific configuration is required.

## Contents

- [Quick start](#quick-start)
- [Supported data sources](#supported-data-sources)
- [Usage and cache management](#usage)
- [Practical examples](#practical-examples)
- [Output and interpretation](#output-and-interpretation)
- [Architecture](#architecture)
- [Development and testing](#development-and-testing)
- [Troubleshooting](#troubleshooting)
- [Responsible use and licensing](#responsible-use-and-licensing)

## Quick start

Clone the repository and enter its directory. For a downloaded archive, enter the extracted project directory instead.

```bash
git clone https://github.com/dbiazus/cti-enrich.git
cd cti-enrich
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
printf '%s\n' '192.0.2.10' '2001:db8::42' > ips.txt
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

Or provide a CSV with an IP column named `ip`, `ip_address`, or `address` (case-insensitive). Comma and semicolon delimiters are supported for the main input. A headerless one-column list is also accepted. Extra CSV columns are ignored; blank and comment rows are skipped. Invalid addresses cause an error rather than being silently discarded. Duplicate canonical addresses are consolidated, including equivalent IPv6 representations. IPv4-mapped IPv6 such as `::ffff:192.0.2.10` is converted to IPv4; the manifest reports how many rows were converted as `ipv4_mapped_rows`.

The first online run may download substantial datasets and build local indexes, with additional CPU time and disk consumption. Subsequent runs reuse verified cache snapshots and their matching indexes until a refresh selects new content. The two default outputs are:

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

Freshness means **time since retrieval**, not the age or validity of individual observations. When a feed carries its own update date, the manifest also records `publisher_updated_utc` and `publisher_freshness`: content already older than `--max-publisher-age-hours` (default 168) when fetched is `STALE`, triggers a warning and is listed in `publisher_stale_sources`. It is still used. CAIDA dates come from the snapshot file name, and snapshots requested with `--bgp-date` are `PINNED_DATE`. Feeds without a date are `UNKNOWN`. Offline mode may use stale verified snapshots and labels them accordingly. The default online mode does not fall back to stale snapshots unless explicitly authorized by `--stale-if-error`. Failed, missing or malformed automatic feeds are reported as unavailable; `--strict-downloads` changes that acquisition behavior to fail the run. A feed that is empty or contains only a header is treated as unavailable during download validation, even if a publisher legitimately has no indicators at that moment.

### Persistent SQLite indexes

The default engine creates one derived SQLite database per parser format and
raw snapshot SHA-256 under `CACHE_DIR/indexes-v2/`. Unchanged source bytes
reuse the same database, regardless of the number of IPs being investigated.
New content is indexed once; prior raw snapshots and indexes remain available
for replay. Building an index takes longer than one streaming scan, so for a
single run per snapshot (for example, a daily job) `--engine scan` is faster.

```bash
# First run against cached snapshots: build indexes locally.
python3 cti_enrich.py ips.txt --offline --stable-output -o indexed.csv

# Warm query: no source reparsing.
python3 cti_enrich.py ips.txt --offline --stable-output -o warm.csv
cmp indexed.csv warm.csv

# Streaming mode without building or opening SQLite indexes.
python3 cti_enrich.py ips.txt --offline --engine scan --stable-output -o scan.csv
cmp indexed.csv scan.csv

# Rebuild derived indexes from verified local source bytes, with no download.
python3 cti_enrich.py ips.txt --offline --rebuild-index

# Benchmark without writing a result file or manifest into /dev.
# Progress and summary go to stderr.
time python3 cti_enrich.py ips.txt --offline --output-format jsonl -o - > /dev/null
```

Raw source snapshots are still SHA-256-verified on each acquisition/replay,
including warm runs. The derived database contains source records (including
manual indicators if supplied), not target IPs. Use `--engine scan` if you
do not want persistent derived copies of sensitive manual sources. Keep the
cache in trusted, access-controlled storage. The engine validates index identity
metadata but does not cryptographically verify every indexed record on every
lookup. If an index is corrupt or suspect, rebuild it. Detected index errors
abort the run rather than reporting negative evidence. Do not rely on SQLite
cache contents as the authoritative evidence; retain the original snapshots.

Derived indexes can be deleted while no processes are using them, without
removing raw snapshots, and are recreated on demand. SQLite may require
substantial additional disk space, particularly when converting large ranges
to disjoint CIDRs. There is no automatic retention/pruning policy. Temporary
candidate lookup tables remain in memory; target rows are not written to the
persistent lookup database. Per-IP `--attributes` CSVs still use a streaming
join and are not indexed. No daemon, GPU, REST server or model is required.

Outputs and manifests must be regular files. Use `-o -` plus shell redirection
to write to a pipe or special device, never pass `-o /dev/null` directly.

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

## Practical examples

Run these examples from the repository directory with Python 3.10 or newer.
Examples that use `jq` require the optional command-line JSON processor;
it is not a Python dependency. Documentation-range addresses, example ASNs,
and synthetic records below are placeholders, not real malicious indicators.
Replace them only with IPs and data that you are authorized to investigate.

### 1. Try the tool without downloading anything

This self-contained, deterministic demo creates an isolated temporary
directory, correlates a synthetic IPv4/IPv6 feed, and removes its files when
the subshell exits. It does not access the network or your normal cache.

```bash
(
  set -euo pipefail
  demo_dir=$(mktemp -d)
  trap 'rm -rf "$demo_dir"' EXIT

  printf '%s\n' '192.0.2.10' '198.51.100.20' '2001:db8::42' \
    > "$demo_dir/ips.txt"
  printf '%s\n' '192.0.2.0/24' '2001:db8::42' \
    > "$demo_dir/indicators.txt"

  python3 cti_enrich.py "$demo_dir/ips.txt" \
    --no-auto --engine scan \
    --feed demo="$demo_dir/indicators.txt" \
    --stable-output --output-format jsonl -o - |
    jq '{ip, evidence: .public_evidence_status,
         matches: .matched_sources,
         prefixes: .feed_demo_matched_prefixes}'
)
```

Expected output, because the indicators are deliberately constructed for
this demonstration:

```json
{
  "ip": "192.0.2.10",
  "evidence": "MATCH_REPORTED",
  "matches": "feed_demo",
  "prefixes": "192.0.2.0/24"
}
{
  "ip": "198.51.100.20",
  "evidence": "NO_MATCH_IN_ASSESSED_SOURCES",
  "matches": "",
  "prefixes": ""
}
{
  "ip": "2001:db8::42",
  "evidence": "MATCH_REPORTED",
  "matches": "feed_demo",
  "prefixes": "2001:db8::42/128"
}
```

### 2. One IPv4 or IPv6 address without creating an input file

These examples assume that the requested automatic datasets have already been
downloaded. The first indexed offline run may build missing SQLite indexes.

```bash
printf '%s\n' '192.0.2.10' |
  python3 cti_enrich.py - --offline --output-format jsonl -o - |
  jq .

printf '%s\n' '2001:db8::42' |
  python3 cti_enrich.py - --offline --output-format jsonl -o - |
  jq '{ip, ip_version, evidence: .public_evidence_status,
       coverage: .threat_source_coverage,
       prefix: .local_bgp_bgp6_prefix,
       origins: .local_bgp_bgp6_origins}'
```

When passing `-` as input, the program spools stdin into a temporary file.
For a reproducible output, you can use `--stable-output`; add
`--manifest single.manifest.json` if you also need an audit record.

### 3. Compact, analyst-friendly summary

```bash
printf '%s\n' '192.0.2.10' |
  python3 cti_enrich.py - --offline --output-format jsonl -o - |
  jq '{
    ip,
    asn: .network_ip2asn_asn,
    organization: .network_ip2asn_as_description,
    country: .network_ip2asn_country_code,
    bgp: (if .ip_version == 4 then .local_bgp_bgp4_prefix
          else .local_bgp_bgp6_prefix end),
    evidence: .public_evidence_status,
    coverage: .threat_source_coverage,
    matched_source_count,
    matched_sources
  }'
```

An empty ASN or route field is not necessarily an error; check its source
status. Reported country is dataset metadata, not verified host location.

### 4. Network attribution only (ASN, BGP and published AWS ranges)

Select network context when you do not need threat-intelligence feeds.

```bash
python3 cti_enrich.py ips.txt --offline \
  --auto-source ip2asn --auto-source bgp4 --auto-source bgp6 \
  --auto-source aws_ranges --output-format jsonl -o - |
  jq '{
    ip,
    asn: .network_ip2asn_asn,
    organization: .network_ip2asn_as_description,
    ipv4_prefix: .local_bgp_bgp4_prefix,
    ipv6_prefix: .local_bgp_bgp6_prefix,
    aws_service: .network_aws_ranges_service,
    aws_region: .network_aws_ranges_region,
    coverage: .threat_source_coverage
  }'
```

With only these context sources selected, threat coverage is
`NOT_REQUESTED`, not a reputation assessment. AWS range membership is
network context, not evidence of malicious activity or of a specific tenant.

### 5. Mixed IPv4/IPv6 lists, CSV exports and compressed input

```bash
cat > mixed.csv <<'EOF'
ip,source,observed_hits
192.0.2.10,synthetic_log,42
198.51.100.20,synthetic_log,0
2001:db8::42,synthetic_log,7
2001:0db8:0:0::42,duplicate,7
EOF

python3 cti_enrich.py mixed.csv --offline -o mixed.enriched.csv
jq '.summary | {input_rows, duplicate_rows, unique_ips}' \
  mixed.enriched.manifest.json

gzip -c mixed.csv > mixed.csv.gz
python3 cti_enrich.py mixed.csv.gz --offline -o compressed.enriched.csv
```

The mixed input has four rows and three unique IPs. The two IPv6 literals
normalize to the same address. Only the IP column is retained from the input;
the source and hit counts are intentionally ignored. To preserve per-IP
attributes, use example 11 below.

### 6. Batch analysis of thousands of IPs

Use an existing authorized IP list; the same command works for one address,
10,000 addresses, or larger lists within the machine's resources.

```bash
python3 cti_enrich.py ips.txt --offline --stable-output \
  --output-format jsonl -o results.jsonl

jq '.summary' results.manifest.json
wc -l results.jsonl
```

The second run on unchanged snapshots reuses the same indexes. There is no
per-target API request or per-target rate limit in the local correlation
engine. Input/output memory, disk capacity, and publisher download policies
still matter.

The following examples operate on `results.jsonl` produced above.

### 7. Filter and summarize public threat evidence

```bash
# Only IPs with at least one reported evidence match.
jq -c 'select(.public_evidence_status == "MATCH_REPORTED") |
  {ip, matched_source_count, matched_sources}' results.jsonl

# IPs that were not assessed (not equivalent to zero reported matches).
jq -c 'select(.public_evidence_status == "NOT_ASSESSED") |
  {ip, threat_source_coverage}' results.jsonl

# Distinct evidence/coverage categories and counts.
jq -s 'group_by([.public_evidence_status, .threat_source_coverage]) |
  map({evidence: .[0].public_evidence_status,
       coverage: .[0].threat_source_coverage,
       ips: length})' results.jsonl

# Review queue, sorted by number of matched source labels (NOT a risk score).
jq -s 'map(select(.matched_source_count > 0)) |
  sort_by(.matched_source_count) | reverse | .[:20] |
  map({ip, matched_source_count, matched_sources})' results.jsonl
```

A source label count includes potentially overlapping provider lists and
local reports. The queue is for analyst review, not an automated blocking
decision. `jq -s` loads the complete JSONL file into memory; for very large
outputs use streaming filters such as the first two commands.

### 8. Investigate individual source matches

```bash
# ThreatFox: published IP-based IOC records and evidence metadata.
jq -c 'select(.local_threatfox_status == "MATCH") |
  {ip,
   records: .local_threatfox_record_count,
   malware: .local_threatfox_malware_printable,
   tags: .local_threatfox_tags,
   threat_type: .local_threatfox_threat_type,
   first_seen: .local_threatfox_first_seen_utc,
   last_seen: .local_threatfox_last_seen_utc,
   confidence: .local_threatfox_confidence_level,
   reporters: .local_threatfox_reporter}' results.jsonl

# URLhaus: IP-literal URL host records, without visiting the URLs.
jq -c 'select(.local_urlhaus_status == "MATCH") |
  {ip, records: .local_urlhaus_record_count,
   threat: .local_urlhaus_threat,
   last_online: .local_urlhaus_last_online}' results.jsonl

# Spamhaus: matching prefixes and published SBL IDs, by family.
jq -c 'select(.feed_spamhaus4_status == "MATCH" or
              .feed_spamhaus6_status == "MATCH") |
  {ip, ipv4_prefixes: .feed_spamhaus4_matched_prefixes,
   ipv6_prefixes: .feed_spamhaus6_matched_prefixes,
   ipv4_sbl: .feed_spamhaus4_sbl_id,
   ipv6_sbl: .feed_spamhaus6_sbl_id}' results.jsonl

# IPsum: publisher-reported number of lists for matching IPs.
jq -c 'select(.feed_ipsum_status == "MATCH") |
  {ip, list_count: .feed_ipsum_list_count}' results.jsonl
```

These fields may contain pipe-delimited summaries of multiple raw records.
A ThreatFox malware name or tag is a publisher-reported association, not
proof of current activity, source ownership, campaign participation, or
exploit success. Confidence values belong to the publisher; they are not a
CTI Enrich risk score. Timestamp values are not paired with individual IOCs
in the flattened output; consult the original snapshot for that detail.

### 9. Audit sources, freshness and coverage

```bash
# Acquisition and freshness details for successfully resolved automatic feeds.
jq '.sources | to_entries |
  map(select(.value | has("cache_status")) |
    {source: .key, cache: .value.cache_status,
     freshness: .value.freshness, fetched_utc: .value.fetched_utc,
     records: .value.records, matched: .value.matched,
     sha256: .value.sha256})' results.manifest.json

# Unavailable sources, including missing credentials or download failures.
jq '.unavailable_sources' results.manifest.json

# Source-by-source correlation coverage (not independent-provider counts).
jq '.source_summary' results.manifest.json

# Derived index reuse/build status and local footprint.
jq '.derived_indexes // {} | to_entries |
  map({index: .key, status: .value.status,
       records: .value.records, bytes: .value.bytes})' results.manifest.json

# Verify the exact output bytes against the recorded digest.
python3 - <<'PYTHON'
import hashlib
import json
from pathlib import Path

manifest = json.loads(Path("results.manifest.json").read_text())
with Path("results.jsonl").open("rb") as stream:
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
expected = manifest["summary"]["output_sha256"]
print("SHA-256:", digest.hexdigest())
print("Verified:", digest.hexdigest() == expected)
if digest.hexdigest() != expected:
    raise SystemExit(1)
PYTHON
```

`ASSESSED` means all **requested threat sources** were successfully assessed.
It does not mean all known CTI sources worldwide were queried, that all
observations are recent, or that addresses without matches are safe. If you
need to fail on unavailable automatic sources, request the intended set and
use `--strict-downloads`.

### 10. Refresh one source without refreshing all other datasets

```bash
# Online: force only IPsum to refresh.
python3 cti_enrich.py ips.txt --refresh --auto-source ipsum \
  -o ipsum-refresh.csv

# Offline: correlate the entire configured source set.
python3 cti_enrich.py ips.txt --offline -o all-cached.csv
```

This does not modify the cache snapshots for other source IDs. The full
offline run may use older snapshots for those sources and will explicitly
report stale or unavailable datasets in the manifest. If all feeds must be
current, instead run the full online job with the required freshness policy.

### 11. Correlate local traffic observations without assuming they are attacks

This example joins independent per-IP telemetry as context and compares it
with a separate synthetic IOC list. Duplicate input IPs are allowed, but an
attributes CSV must contain exactly one row per canonical IP; aggregate
duplicates before supplying it.

```bash
cat > observed.csv <<'EOF'
ip,hits,window
192.0.2.10,42,synthetic_window
198.51.100.20,0,synthetic_window
EOF

cat > investigation.txt <<'EOF'
192.0.2.10
198.51.100.20
2001:db8::42
EOF

printf '%s\n' '192.0.2.10' '2001:db8::42' > local-report.txt

python3 cti_enrich.py investigation.txt --no-auto --engine scan \
  --report example=local-report.txt --attributes telemetry=observed.csv \
  --output-format jsonl -o investigation.jsonl

jq -c '{ip,
  traffic_coverage: .attr_telemetry_coverage,
  hits: .attr_telemetry_hits,
  report: .report_example_status,
  evidence: .public_evidence_status}' investigation.jsonl
```

The first IP has a reported match and 42 recorded hits; the second has an
observed zero and no report match; the IPv6 address has a report match but
no telemetry row. `NOT_COVERED` is not the same as zero hits.

To include cached public CTI and local traffic context together, omit
`--no-auto` and add `--offline`:

```bash
python3 cti_enrich.py investigation.txt --offline --engine scan \
  --attributes telemetry=observed.csv \
  --output-format jsonl -o investigation-public.jsonl
```

Here the local customer observations remain context; they never increment
`matched_source_count`. A `--report` is an explicitly supplied reported
indicator list and does count as an evidence label. Choose the input type
according to its meaning, not according to whether a higher match count is
desired.

If telemetry counts have been independently validated, compare the number of
recorded hits associated with evidence matches against total recorded hits:

```bash
jq -s '
  map(select(.attr_telemetry_coverage == "ROW_PRESENT") |
      (.attr_telemetry_hits | tonumber?) as $hits |
      select($hits >= 0) | . + {hits: $hits}) as $observed |
  ($observed | map(.hits) | add // 0) as $total |
  ($observed | map(select(.public_evidence_status == "MATCH_REPORTED") |
                  .hits) | add // 0) as $matched |
  {ips_with_valid_counts: ($observed | length),
   observed_hits: $total,
   hits_from_ips_with_reported_evidence: $matched,
   share_pct: (if $total > 0 then 100 * $matched / $total else null end)}
' investigation-public.jsonl
```

This measures association, not attribution. It does not establish that
particular requests were malicious or that a reported framework generated
them. Missing, malformed, or negative hit counts are excluded rather than
converted to zero.

### 12. Add local BGP and normalized network context

```bash
cat > route-snapshot.txt <<'EOF'
192.0.2.0 24 64496
2001:db8:: 32 64497
EOF

cat > network-context.csv <<'EOF'
ip,allocation_source,validation
192.0.2.10,synthetic,example
2001:db8::42,synthetic,example
EOF

python3 cti_enrich.py investigation.txt --no-auto --engine scan \
  --bgp lab=route-snapshot.txt \
  --attributes network=network-context.csv \
  --output-format jsonl -o - |
  jq '{ip, prefix: .local_bgp_lab_prefix,
       origins: .local_bgp_lab_origins,
       context_coverage: .attr_network_coverage,
       threat_coverage: .threat_source_coverage}'
```

The route fixture uses CAIDA prefix-to-AS syntax. The network attributes
file illustrates how to join independently prepared context, e.g. a
normalized historical BGP or RPKI assessment. CTI Enrich does not directly
validate ROAs or carry out RPKI validation from this CSV.

For an actual historical CAIDA snapshot, explicitly specify a past UTC date
and limit acquisition to the network sources you need:

```bash
python3 cti_enrich.py ips.txt --bgp-date 2025-01-15 \
  --auto-source bgp4 --auto-source bgp6 \
  -o historic-routing.csv
```

Availability depends on the publisher archive. Check the actual snapshot
filename and SHA-256 in the resulting manifest; the adapter may select an
earlier available date within the documented four-day search window.

### 13. Replay a historical investigation and compare results

```bash
python3 cti_enrich.py ips.txt --offline --stable-output \
  --output-format jsonl -o original.jsonl

python3 cti_enrich.py ips.txt --offline --stable-output \
  --replay-manifest original.manifest.json \
  --output-format jsonl -o replay.jsonl

cmp original.jsonl replay.jsonl
```

A zero exit code from `cmp` means identical output bytes. The new replay
manifest retains its own runtime information. Use the same version and
Python interpreter, exact input, output format, and any manual sources.
A replay of an incomplete assessment remains incomplete.

### 14. Linux and macOS shell integration

For an interactive analyst workflow, add this shell function to your
shell profile after setting `CTI_HOME` to your actual checkout location.

```bash
export CTI_HOME="$HOME/Downloads/cti-enrich"

cti() {
  if [ "$#" -ne 1 ]; then
    printf 'Usage: cti IP_ADDRESS\n' >&2
    return 2
  fi
  printf '%s\n' "$1" |
    python3 "$CTI_HOME/cti_enrich.py" - --offline \
      --output-format jsonl -o -
}

cti 192.0.2.10 | jq '{ip, matched_sources, threat_source_coverage}'
cti 2001:db8::42 | jq .
```

Set `CTI_HOME` once and ensure `python3` points to Python 3.10+.
The function does not contact publishers in offline mode, but it may
create local derived indexes. Application output
is JSONL on stdout; diagnostic messages go to stderr. For Bash pipelines
where a downstream command must not mask an upstream failure, enable
`set -o pipefail`.

### 15. Use an isolated cache and measure lookup performance

```bash
# Use an alternate disk location instead of the shared default cache.
mkdir -p "$HOME/cti-local-cache"
python3 cti_enrich.py ips.txt --cache-dir "$HOME/cti-local-cache" \
  --auto-source ip2asn --auto-source bgp4 --auto-source bgp6

# Reuse the same selected datasets and indexes offline.
time python3 cti_enrich.py ips.txt \
  --cache-dir "$HOME/cti-local-cache" --offline \
  --auto-source ip2asn --auto-source bgp4 --auto-source bgp6 \
  --output-format jsonl -o - > /dev/null

du -sh "$HOME/cti-local-cache"
```

A warm run still hashes raw snapshots for integrity verification and includes
Python startup, parsing of the target list, index lookups and output writing.
Do not confuse the timing of a single in-memory lookup with end-to-end CLI
latency. To measure without a persistent derived index, add `--engine scan`.

## Output and interpretation

The stable core includes:

| Field | Meaning |
|---|---|
| `ip`, `ip_version` | Canonical address and address family |
| `is_global`, `is_private`, `is_loopback`, `is_link_local`, `is_multicast` | Address characteristics reported by Python's `ipaddress` module |
| `public_evidence_status` | `MATCH_REPORTED`, `NO_MATCH_IN_ASSESSED_SOURCES`, or `NOT_ASSESSED` |
| `threat_source_coverage` | Run-level coverage: `ASSESSED`, `PARTIAL`, `UNAVAILABLE`, or `NOT_REQUESTED` |
| `matched_source_count` | Number of matched threat-evidence source labels |
| `matched_provider_count` | Same matches, counting each publisher once (Spamhaus, abuse.ch, blocklist.de). IPsum aggregates other lists and may still overlap them |
| `matched_sources` | Sorted, pipe-delimited matched threat-evidence source labels |
| `processed_utc` | UTC processing timestamp (blank with `--stable-output`) |

The remaining columns are source-prefixed attributes: for example, `feed_ipsum_list_count`, `network_ip2asn_asn`, `local_bgp_bgp4_prefix`, and `local_threatfox_tags`. They include each source's match status. Snapshot digests are recorded once per source in the manifest, not repeated in every row, so keep the manifest with the output. BGP status is `OBSERVED` or `NOT_OBSERVED_IN_SNAPSHOT`; other assessed sources use `MATCH` or `NO_MATCH_IN_SNAPSHOT`. Single-family sources (`spamhaus4`, `spamhaus6`, `bgp4`, `bgp6`) use `NOT_APPLICABLE` for addresses of the other family. Unavailable automatic sources use `UNAVAILABLE`, with their source-specific value columns present but blank.

Multiple values are aggregated as sorted, pipe-delimited strings. This is a summary rather than a lossless record-by-record relationship; use the original publisher snapshot when detailed provenance is needed. CSV escapes formula-like string values; JSONL preserves original string values and JSON types. Treat both outputs as untrusted data, not executable instructions.

The manifest contains the program/schema version, Python version, settings, source filenames, SHA-256 digests, record and match counts (where available), automatic source freshness and acquisition outcomes, source availability, summary counts, and the output SHA-256.

**A match is not a verdict.** An IP can be reassigned, shared by many tenants, associated with historical activity, or mentioned incorrectly in a feed. A missing match does not establish safety. Public intelligence cannot by itself establish actual customer traffic, exploit success, operator identity, or campaign attribution. Source counts are neither an independent-source confidence score nor a threat severity ranking.

## Architecture

```mermaid
flowchart TD
    D[Publisher bulk datasets] --> E[Verify or download SHA-256 snapshot]
    G[Optional local datasets] --> F[Shared source parsers]
    E --> F
    F --> S[Derived SQLite index per source digest]
    A[Input IP list] --> B[Canonicalize and deduplicate]
    B --> C[Generate candidate prefix keys]
    C --> H[Indexed lookup and deterministic aggregation]
    S --> H
    H --> I[Network context]
    H --> J[Threat evidence]
    I --> K[CSV or JSONL]
    J --> K
    K --> L[Audit manifest]
```

The SQLite engine uses packed binary IPv4/IPv6 addresses, prefix lengths, and
address family as a composite lookup key. Exact IP indicators are full-length
prefixes. IPtoASN intervals are converted into disjoint CIDR covers; overlapping
independent records are retained. BGP computes the longest matching prefix and
merges equal-specificity origins. Duplicate source records retain their original
semantics and source counts. Query batches of up to 512 target IPs are joined
against snapshot-specific primary keys, using only prefix lengths present in
that source. All evidence classification and output aggregation remain
deterministic. The output has 77 columns with all automatic sources selected.

The optional scan engine uses a target-only sorted integer index,
binary search for range matches, and exact-match dictionaries. Both engines
use the same source parsers and must produce identical output.

Outbound automatic acquisition uses fixed publisher bulk endpoints (and CAIDA listings), HTTPS, bounded downloaded file sizes, and a same-host redirect policy. No per-target DNS, HTTP or port probing is performed by the program. The cache records retrieval provenance, not cryptographic authentication of each publisher's original observations. Keep the cache and replay manifests in trusted local storage.

## Development and testing

The main code is documented with docstrings describing its inputs, outputs, errors, and responsibility boundaries.

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile cti_enrich.py
```

Tests build synthetic datasets in temporary directories, validate all 16
automatic adapter paths using a fixture cache, compare stable CSV and JSONL
bytes between the SQLite and scan engines, check IPv4/IPv6 interval boundaries
and overlaps, rebuild behavior, corrupt-index failure, and replay. They do not
contact external publishers or scan targets.

Run a synthetic offline performance benchmark:

```bash
python3 tests/benchmark_synthetic.py --records 250000 --targets 10000
```

This compares the scan engine with cold and warm SQLite lookups across two
synthetic network-context datasets and verifies identical output bytes. It is
not a benchmark of the 16 live feeds or a guarantee of production performance.

The runtime uses Python 3.10+ syntax and standard-library APIs. This package was validated on Python 3.11, 3.12 and 3.13; other supported Python versions and operating systems should be covered by downstream CI.

## Troubleshooting

| Symptom | Meaning / action |
|---|---|
| `cti_enrich.py: No such file or directory` | Change into the cloned repository before invoking Python. |
| `ips.txt: No such file or directory` | Create the input file or supply its absolute path; the program does not invent an IP list. |
| Invalid IP on line N | Remove terminal-paste artifacts, ports, CIDRs or hostnames; input accepts literal IPv4/IPv6 addresses only. |
| `ABUSECH_AUTH_KEY not available` | Use the documented environment-variable approach, or work with valid cached abuse.ch data. |
| `PARTIAL` / `UNAVAILABLE` | Inspect `unavailable_sources` in the manifest; use `--strict-downloads` if incomplete automatic coverage must halt the job. |
| `NOT_REQUESTED` | No threat sources were requested; network-only lookups do not establish reputation. |
| `STALE_OFFLINE` / `FALLBACK` | The run used older verified source data; inspect its retrieval time. Refresh online when appropriate. |
| Initial `BUILD` messages take time | Normal first-use indexing; repeat with unchanged snapshots to measure warm-query latency. |
| Derived SQLite index error | Rerun with `--rebuild-index --offline` while preserving the original raw snapshots. `--engine scan` works without indexes. |
| `Permission denied` when using `-o /dev/null` | Output paths use atomic file replacement. Use `-o - > /dev/null` instead; root privileges are not needed. |
| `jq: command not found` | Install jq separately if desired, or consume JSONL using Python's standard `json` module. |
| `cmp` reports different output | Check that both runs use the same input, source digests, selected sources, Python version, manual data, output format and `--stable-output`. |
| Cache grows over time | Old content-addressed snapshots and indexes are deliberately retained for replay. Inspect usage with `du -sh`; only remove unneeded derived indexes after stopping active users. |

Inspect the available CLI flags at any time:

```bash
python3 cti_enrich.py --version
python3 cti_enrich.py --help
```

## Responsible use and licensing

Use the tool for defensive research and authorized security operations. Do not automatically block, accuse, or attribute activity solely on the basis of a public-source match. Review each data provider's terms, attribution requirements, rate limits and commercial-use or redistribution restrictions before downloading, using or sharing its datasets or derived data.

CTI Enrich is licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Daniel Biazus.

The license covers this software only. No publisher snapshots or private IP lists are included, and external datasets retain their own terms, some of which restrict commercial use.

Never commit API keys, private investigation inputs, cached snapshots, or enriched outputs. The included `.gitignore` provides a starting point but is not a substitute for reviewing staged changes before publishing.
