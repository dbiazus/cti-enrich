# CTI Enrich

Turn a list of IPs into explained datapoints for deciding what to block.

- **Explained, not scored.** Every suggestion names the rules behind it.
- **Aware of collateral damage.** CDNs, search crawlers, private addresses and your own ranges are never suggested.
- **Private.** Datasets are downloaded in bulk and matched locally. Your IPs are never sent to anyone.
- **Auditable.** Each run writes a manifest with source hashes, dates and the policy used.
- **No dependencies.** One Python 3.10+ file, standard library only.

## Quick start

```bash
git clone https://github.com/dbiazus/cti-enrich.git
cd cti-enrich
python3 cti_enrich.py 193.47.62.152 10.0.0.1
```

```text
IP             SUGGESTION       REASONS             CC  ASN  NETWORK
10.0.0.1       DO_NOT_BLOCK     NON_GLOBAL_ADDRESS
193.47.62.152  BLOCK_CANDIDATE  IPSUM_LISTS:10      ...
```

The first run downloads the datasets and builds local indexes, which can take a
few minutes. Later runs reuse them for 24 hours.

## Common tasks

```bash
# Everything known about one address
python3 cti_enrich.py 193.47.62.152

# Enrich a list: writes ips.enriched.csv and ips.enriched.manifest.json
python3 cti_enrich.py ips.txt

# Create a blocklist, protecting your own ranges
python3 cti_enrich.py ips.txt --never-block own=my-ranges.txt --blocklist block.txt

# See only what needs a human decision
python3 cti_enrich.py ips.txt --output-format table --only REVIEW

# Pick columns; wildcards work in every format
python3 cti_enrich.py ips.txt --columns 'block_*,network_ip2asn_*,local_threatfox_*' -o short.csv

# Read from another command, write JSON Lines to stdout
cat ips.txt | python3 cti_enrich.py - --output-format jsonl -o -
```

Input is a text file with one address per line, or a CSV with an `ip`,
`ip_address` or `address` column. `.gz` files work too. Duplicates are merged,
and `::ffff:a.b.c.d` is treated as IPv4. An invalid address stops the run.

Results go to stdout or a file. Messages go to stderr, so piping is safe.

## How the suggestion is made

| `block_suggestion` | Meaning |
|---|---|
| `BLOCK_CANDIDATE` | Strong, fresh evidence, and no sign of shared infrastructure |
| `REVIEW` | Weak, old or context-only evidence, or a safety check that could not run |
| `DO_NOT_BLOCK` | Protected address, whatever the evidence |
| `NO_EVIDENCE` | No match in the assessed sources. This does not mean safe |
| `NOT_ASSESSED` | No threat source was available |

Inbound and outbound traffic are judged separately. Evidence is strong when one
of these is true:

| Rule | Direction | Change it with |
|---|---|---|
| Listed in Spamhaus DROP | Both | |
| Listed by 2 or more publishers, not counting IPsum | Per direction | `--block-min-providers` |
| On 3 or more lists according to IPsum | Inbound | `--block-min-ipsum` |
| Malware server in Feodo, in ThreatFox with confidence 75 or more, or online in URLhaus | Outbound | |

`block_reasons` lists what applied:

| Reason | Meaning |
|---|---|
| `SPAMHAUS_DROP`, `PROVIDERS:n`, `IPSUM_LISTS:n` | Evidence found. Lists from one publisher count once |
| `LOCAL_REPORT:name` | Your own `--feed` or `--report` file lists it. Counts as one publisher |
| `MALWARE_SERVER:source` | Confirmed and recent. `MALWARE_SERVER_WEAK` means low confidence or offline |
| `STALE_EVIDENCE` | Some matches were ignored: old cache, stalled publisher, or a ThreatFox/URLhaus record older than 30 days (`--block-max-ioc-age-days`) |
| `AOF_REPORTED`, `AOF_CONSOLE`, `AOF_CONSOLE_PAST` | Link to an agentic offensive framework. See below |
| `TOR_EXIT` | Tor exit relay. Blocking it is a policy choice |
| `SHARED_CDN`, `SEARCH_CRAWLER`, `NON_GLOBAL_ADDRESS`, `NEVER_BLOCK_LIST:name` | Why the address is protected |
| `GUARD_NOT_CHECKED:source` | CDN or crawler ranges were missing, so the candidate was held for review. Override with `--allow-unchecked-guards` |

`block_direction` tells which traffic to block:

- `INBOUND`: addresses reported attacking. Use in a WAF or edge firewall.
- `OUTBOUND`: malware servers that infected machines contact (Feodo, ThreatFox, URLhaus). Use in a proxy or egress firewall.

## Agentic offensive frameworks

Tools such as ARTEX, Cairn, CyberStrikeAI and PentAGI let AI agents run attacks.
Three columns combine every source that tracks them:

| `aof_class` | Meaning | Effect |
|---|---|---|
| `REPORTED_IN_ATTACK` | Named in a published attack report, by the FBI or Microsoft for example | Counts as one publisher |
| `CONSOLE_SEEN` | A framework console is currently seen on the address | Review only |
| `CONSOLE_PAST` | One was seen or reported before; the tenant may have changed | Review only |

`aof_tools` names the frameworks and `aof_last_seen` gives the latest date.

A console is not proof of an attack: these tools also serve authorized testers,
researchers and honeypots. Attackers often work through proxies, so an address
without a class may still belong to an agentic attack.

## Using a blocklist

| Option | Effect |
|---|---|
| `--blocklist FILE` | Write the candidates to a file |
| `--blocklist-direction` | `inbound` (default) or `outbound` |
| `--blocklist-format` | `plain` (default), or `aws-waf` for one IP set body per family |
| `--blocklist-ttl-days` | Expiry written in the plain header (default 7) |

1. Put customers, partners, monitoring and research scanners you accept in `--never-block`. The tool cannot know them. IPsum lists scanners such as Censys and Shodan, so they can become candidates.
2. Deploy in count or log mode first and look for legitimate users.
3. Regenerate the list instead of extending it. Addresses change hands quickly.

Only addresses from your input are written; ranges are never widened. Check the
address quota of your firewall or AWS WAF IP set before uploading.

## Sources

| Source ID | Publisher | Use |
|---|---|---|
| `spamhaus4`, `spamhaus6` | [Spamhaus DROP](https://www.spamhaus.org/drop/) | Evidence, both directions |
| `ipsum` | [IPsum](https://github.com/stamparm/ipsum), an aggregate of 30+ lists | Evidence, inbound |
| `dshield` | [DShield](https://www.dshield.org/) | Evidence, inbound |
| `blocklist_de`, `blocklist_de_apache`, `blocklist_de_ssh` | [blocklist.de](https://www.blocklist.de/) | Evidence, inbound |
| `cins_army` | [CINS Score](https://cinsscore.com/) | Evidence, inbound |
| `et_compromised` | [Emerging Threats](https://rules.emergingthreats.net/) | Evidence, inbound |
| `feodo` | [Feodo Tracker](https://feodotracker.abuse.ch/) | Evidence, outbound |
| `threatfox` | [ThreatFox](https://threatfox.abuse.ch/) | Evidence, outbound. Needs a key |
| `urlhaus` | [URLhaus](https://urlhaus.abuse.ch/) | Evidence, outbound. Needs a key |
| `aws_ranges` | [AWS IP ranges](https://ip-ranges.amazonaws.com/ip-ranges.json) | Protection and context |
| `cloudflare4`, `cloudflare6` | [Cloudflare](https://www.cloudflare.com/ips/) | Protection |
| `googlebot` | [Google crawlers](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests) | Protection |
| `aof_reported` | [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections), MIT | Evidence, both directions. Medium and high confidence addresses until their review date |
| `aof_exposure` | [Offensive Agency](https://www.offensive.agency/), data by ONYPHE, CC BY 4.0 | Context: consoles seen now, 30+ frameworks |
| `aof_shodan_artex`, `aof_shodan_cairn`, `aof_shodan_cyberstrikeai` | [artex-and-friends](https://github.com/brunomarx/artex-and-friends), data from Shodan, no license stated | Context: consoles seen now |
| `aof_history` | [Cipher Cortex](https://github.com/CipherCortex/artex-iocs), MIT | Context: past consoles and infrastructure |
| `tor_exit` | [Tor Project](https://check.torproject.org/torbulkexitlist) | Context |
| `ip2asn` | [IPtoASN](https://iptoasn.com/) | Context: ASN, owner, country |
| `bgp4`, `bgp6` | [CAIDA RouteViews](https://data.caida.org/datasets/routing/) | Context: prefix and origin |

ThreatFox and URLhaus need a free abuse.ch key. Without it they are skipped and
reported as unavailable:

```bash
read -rsp "abuse.ch Auth-Key: " ABUSECH_AUTH_KEY && export ABUSECH_AUTH_KEY
```

Add your own data:

| Option | Use |
|---|---|
| `--feed NAME=FILE` | IP/CIDR list that counts as evidence |
| `--report NAME=FILE` | Indicators from a report; counts as evidence |
| `--attributes NAME=FILE` | CSV with an `ip` column joined as context, e.g. hits from your WAF |
| `--bgp NAME=FILE` | Your own CAIDA prefix-to-AS file |

## Cache and reproducibility

| Option | Effect |
|---|---|
| `--refresh` | Download everything again |
| `--offline` | Use only the cache; no network access |
| `--auto-source NAME` | Use only this source; repeatable |
| `--max-age-hours N` | Reuse downloads for N hours (default 24) |
| `--stale-if-error` | Use the cached copy if a download fails |
| `--strict-downloads` | Stop if any source is unavailable |
| `--engine scan` | Do not store indexes. Faster for a single run on new data |
| `--verbose` | Show the cache status of every source |

Run `--help` for the rest. The cache lives in `~/.cache/cti-enrich` and is never
cleaned automatically, so old runs stay reproducible:

```bash
python3 cti_enrich.py ips.txt --stable-output -o first.csv
python3 cti_enrich.py ips.txt --stable-output --offline \
  --replay-manifest first.manifest.json -o again.csv
cmp first.csv again.csv
```

## Reading the results

- Columns are named after their source: `feed_ipsum_list_count`, `network_ip2asn_asn`, `local_threatfox_malware_printable`. With every source selected there are 116.
- Each source has a status: `MATCH`, `NO_MATCH_IN_SNAPSHOT`, `UNAVAILABLE`, or `NOT_APPLICABLE` for the other IP family. BGP uses `OBSERVED` and `NOT_OBSERVED_IN_SNAPSHOT`.
- Several values in one cell are joined with `|`.
- The manifest holds source dates and hashes, unavailable sources, the policy, the output hash and the main networks in your list. Keep it with the results.
- CSV values that look like formulas are escaped. Treat all feed text as untrusted.

## Limits

- A match is a report, not proof. Addresses are reassigned, shared and sometimes listed by mistake.
- An IP cannot show what was requested, whether an attack worked or who was behind it. That needs logs.

## Troubleshooting

| Message | What to do |
|---|---|
| `Unavailable: threatfox (ABUSECH_AUTH_KEY not available)` | Set the key, or ignore it |
| `WARNING: ... has not been updated by its publisher` | Nothing. Its matches no longer support blocking |
| `WARNING: n sources come from an old cache` | Run without `--offline`, or with `--refresh` |
| Many `GUARD_NOT_CHECKED` | Include `aws_ranges`, `cloudflare4`, `cloudflare6` and `googlebot` in the run |
| Invalid IP near line N | Remove ports, CIDRs or hostnames from the input |
| `connection closed after X of Y MB` | The server cut the transfer three times. Run again later, or add `--stale-if-error` to use the cached copy |
| SQLite index error | Run again with `--rebuild-index` |
| Cache too large | Delete `indexes-*` in the cache directory; indexes are rebuilt when needed |

## Development

```bash
python3 -m unittest discover -s tests
python3 tests/benchmark_synthetic.py
```

Tests run offline on synthetic data, on Python 3.10 to 3.14, for every push and
pull request. They check that the SQLite and scan engines
write identical bytes.

## License

[Apache License 2.0](LICENSE). Copyright 2026 Daniel Biazus.

The license covers this software only. Each dataset keeps its own terms, and a
blocklist built from them is subject to those terms. DShield is published under a
non-commercial license, and Offensive Agency data requires attribution to ONYPHE. The
artex-and-friends feed states no license, so ask its author before redistributing it.
