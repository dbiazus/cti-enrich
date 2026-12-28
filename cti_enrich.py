#!/usr/bin/env python3
# Copyright 2026 Daniel Biazus
# SPDX-License-Identifier: Apache-2.0
"""Turn a list of IPs into explained datapoints for deciding what to block.

  cti_enrich.py 192.0.2.10                       look up addresses on the terminal
  cti_enrich.py ips.txt                          enrich a TXT/CSV list into a CSV file
  cti_enrich.py ips.txt --blocklist block.txt    also write the block candidates

Publisher datasets are downloaded in bulk and matched locally. Your addresses are
never sent to anyone. Set ABUSECH_AUTH_KEY to include ThreatFox and URLhaus.
"""

import argparse
import csv
import fnmatch
import gzip
import hashlib
import http.client
import io
import ipaddress as iplib
import itertools
import json
import math
import os
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from bisect import bisect_left
from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import quote, urlsplit

VERSION = '4.1.1'
VERBOSE = False


def log(message):
    """Write a progress line to stderr, only with --verbose."""
    if VERBOSE:
        print(message, file=sys.stderr, flush=True)


IP_KEYS = ('ip', 'ip_address', 'address')


def utc():
    """Return the current UTC timestamp as an ISO 8601 string."""
    return datetime.now(timezone.utc).isoformat()


def sha(path):
    """Calculate the SHA-256 digest of a file.

    Args:
        path: Path to the file, read in binary mode in 1 MiB chunks.

    Returns:
        Lowercase hexadecimal digest of the original bytes.
    """
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1024 * 1024), b''):
            h.update(b)
    return h.hexdigest()


@contextmanager
def text(path):
    """Open a dataset as a UTF-8 text stream with optional BOM handling.

    Accepts plain files, gzip archives, or ZIP archives containing exactly
    one CSV member. The context manager closes all underlying streams.

    Args:
        path: Path to the dataset.

    Yields:
        Readable text file object with CSV-compatible newline handling.

    Raises:
        ValueError: A ZIP archive has zero or multiple CSV members.
        OSError: The file cannot be opened or read.
    """
    path = Path(path)
    if path.suffix.lower() == '.zip':
        with zipfile.ZipFile(path) as z:
            names = [n for n in z.namelist() if n.lower().endswith('.csv') and not n.endswith('/')]
            if len(names) != 1:
                raise ValueError(f'{path}: expected exactly one CSV inside ZIP')
            with z.open(names[0]) as raw, io.TextIOWrapper(raw, encoding='utf-8-sig', newline='') as f:
                yield f
    elif path.suffix.lower() == '.gz':
        with gzip.open(path, 'rt', encoding='utf-8-sig', newline='') as f:
            yield f
    else:
        with open(path, encoding='utf-8-sig', newline='') as f:
            yield f


def address(s):
    """Normalize an IPv4 or IPv6 literal to its canonical string form.

    Whitespace is stripped; CIDRs, hostnames and IPv6 zone identifiers are
    not accepted. IPv4-mapped IPv6 (::ffff:a.b.c.d, common in dual-stack
    logs) becomes the embedded IPv4 address, so it matches IPv4 sources.
    No DNS or network requests are performed.

    Args:
        s: Input value convertible to a string.

    Returns:
        Canonical IP address string.

    Raises:
        ValueError: The address is invalid or includes a scope identifier.
    """
    a = iplib.ip_address(str(s).strip())
    if getattr(a, 'scope_id', None):
        raise ValueError('IPv6 scope identifiers are not supported')
    return str(getattr(a, 'ipv4_mapped', None) or a)


def unmap_network(net):
    """Convert an IPv4-mapped IPv6 network to IPv4, matching address().

    ::ffff:0:0/96 covers all of IPv4 and is returned unchanged.
    """
    if net.version == 6 and net.prefixlen > 96 and net.network_address.ipv4_mapped:
        return iplib.ip_network((net.network_address.ipv4_mapped, net.prefixlen - 96))
    return net


def is_address(value):
    """Tell whether a command-line argument is an IP address rather than a file."""
    try:
        return bool(address(value))
    except ValueError:
        return False


def key(fields, choices):
    """Return the original header for the first matching normalized alias.

    Args:
        fields: Original CSV column names.
        choices: Candidate aliases, in preference order, using lowercase.

    Returns:
        Original header name, or None if no alias matches.
    """
    lookup = {k.strip().lower(): k for k in fields}
    return next((lookup[x] for x in choices if x in lookup), None)


def read_ip_csv(path):
    """Iterate a comma-delimited attribute CSV keyed by canonical IP.

    Yields:
        Tuples of (ip, row dictionary, IP column name, all column names).

    Raises:
        ValueError: Missing IP header, duplicate headers, malformed rows
            or invalid address. Duplicate addresses are checked by the caller.
    """
    with text(path) as f:
        r = csv.DictReader(f)
        fields = r.fieldnames or []
        if len(fields) != len({name.strip().lower() for name in fields}):
            raise ValueError(f'{path}: duplicate headers')
        k = key(fields, IP_KEYS)
        if not k:
            raise ValueError(f'{path}: no ip column')
        for row in r:
            if None in row or any(v is None for v in row.values()):
                raise ValueError(f'{path}: malformed row {r.line_num}')
            yield address(row[k]), row, k, fields


def load_input(path):
    """Load and deduplicate the required IP list.

    Accept a single-column list with or without an IP header, or a
    comma/semicolon-delimited CSV with an ip, ip_address or address
    column. Ignore blank rows, comment rows and non-IP columns.

    Args:
        path: Input file path; compressed text is supported by text().

    Returns:
        Tuple of unique canonical IP strings in insertion order and
        counters for parsed input rows, duplicates and IPv4-mapped rows.

    Raises:
        ValueError: Empty input, duplicate headers, invalid IPs or
            inconsistent row width.
    """
    unique = {}
    total = 0
    mapped = 0
    with text(path) as f:
        # First non-comment row decides whether this is a header or plain list.
        first = None
        for line in f:
            if line.strip() and not line.lstrip().startswith('#'):
                first = line
                break
        if first is None:
            raise ValueError('Empty input')
        delimiter = ';' if ';' in first and ',' not in first else ','
        reader = csv.reader(itertools.chain([first], f), delimiter=delimiter)
        header = next(reader)
        names = [value.strip().lower() for value in header]
        ip_column = next((names.index(name) for name in IP_KEYS if name in names), None)
        if ip_column is not None:
            if len(names) != len(set(names)):
                raise ValueError('Duplicate input header')
            iterable = reader
        else:
            ip_column = 0
            if len(header) != 1:
                raise ValueError('Headerless input must contain exactly one IP per row')
            iterable = itertools.chain([header], reader)
        width = len(header)
        for row in iterable:
            if not row or not any(v.strip() for v in row) or row[0].lstrip().startswith('#'):
                continue
            if len(row) != width:
                raise ValueError(f'{path}: malformed input row near line {reader.line_num}')
            try:
                ip = address(row[ip_column])
            except ValueError as exc:
                raise ValueError(f'{path}: invalid IP near line {reader.line_num}: {exc}') from None
            total += 1
            mapped += ':' in row[ip_column] and ':' not in ip
            unique[ip] = None
    if not unique:
        raise ValueError('Empty input')
    return list(unique), {
        'input_rows': total,
        'duplicate_rows': total - len(unique),
        'ipv4_mapped_rows': mapped,
    }


def pair(s):
    """Parse a CLI NAME=PATH argument into a lowercase label and Path.

    Raises:
        argparse.ArgumentTypeError: The label or path is malformed.
    """
    name, sep, path = s.partition('=')
    if not sep or not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_]*', name) or not path:
        raise argparse.ArgumentTypeError('Expected NAME=PATH (name: letters, numbers, underscore)')
    return name.lower(), Path(path)


def pack(values):
    """Return unique nonempty string values sorted and joined by a pipe.

    None-like strings are excluded. This is a display aggregation, not
    a lossless serialization of the individual source records.
    """
    return '|'.join(
        sorted({str(v) for v in values if str(v).strip() and str(v).lower() not in {'none', 'null'}})
    )


def domain(value):
    """Extract a hostname from a parsed URL without resolving or visiting it.

    Returns an empty string for invalid URLs or missing hostnames.
    """
    try:
        return urlsplit(value).hostname or ''
    except ValueError:
        return ''


class PrefixIndex:
    """Index the requested IPs, partitioned by address family.

    Store sorted integer addresses and an exact-match dictionary for each
    family. Memory is O(N); host lookups are expected O(1) and prefix
    or range lookups are O(log N + K), where K is the match count.
    Only requested IPs are indexed, not entire publisher datasets.
    """

    def __init__(self, targets):
        """Build an in-memory index from canonical target IP strings.

        Args:
            targets: Iterable of IPv4 and IPv6 literals to look up.
        """
        by_version = defaultdict(list)
        for ip in targets:
            a = iplib.ip_address(ip)
            by_version[a.version].append((int(a), ip))
        self.index = {}
        self.exact = {}
        for version, values in by_version.items():
            values.sort()
            self.index[version] = ([v[0] for v in values], [v[1] for v in values])
            self.exact[version] = dict(values)

    def matching(self, net):
        """Return requested IPs contained in an IPv4 or IPv6 network.

        Args:
            net: An ipaddress network object.

        Returns:
            Sequence of matching canonical IP strings; empty if none match.
        """
        if net.version not in self.index:
            return ()
        values, ips = self.index[net.version]
        start = int(net.network_address)
        if net.prefixlen == net.max_prefixlen:
            ip = self.exact[net.version].get(start)
            return (ip,) if ip is not None else ()
        lo = bisect_left(values, start)
        hi = bisect_left(values, start + (1 << (net.max_prefixlen - net.prefixlen)), lo)
        return ips[lo:hi]

    def matching_range(self, start, end):
        """Return requested IPs in an inclusive address interval.

        Args:
            start: Lower bound, an ipaddress address object.
            end: Upper bound, an address object of the same family.

        Returns:
            Sequence of matching canonical IP strings.

        Raises:
            ValueError: Address families differ or bounds are reversed.
        """
        if start.version != end.version or int(start) > int(end):
            raise ValueError('Invalid address range')
        if start.version not in self.index:
            return ()
        values, ips = self.index[start.version]
        lo = bisect_left(values, int(start))
        hi = bisect_left(values, int(end) + 1, lo)
        return ips[lo:hi]


def list_matches(path, index, fmt='plain'):
    """Correlate a local IP/CIDR indicator feed with the target index.

    Args:
        path: Feed file path.
        index: PrefixIndex for requested IPs.
        fmt: plain, spamhaus, ipsum or dshield parser identifier.

    Returns:
        Tuple (matches, record_count, details). Matches maps each target
        to matched CIDR strings; details maps targets to field/value sets.
        The count includes parsed records, not just matching records.

    Raises:
        ValueError: A feed is empty or contains invalid records.
    """
    matches = defaultdict(set)
    details = defaultdict(lambda: defaultdict(set))
    n = 0
    for net, attrs in parse_feed_records(path, fmt):
        n += 1
        for ip in index.matching(net):
            matches[ip].add(str(net))
            for field, value in attrs.items():
                if value not in (None, ''):
                    details[ip][field].add(str(value))
    if not n:
        raise ValueError(f'{path}: empty indicator feed')
    return matches, n, details


def parse_bgp_records(path):
    """Yield validated CAIDA prefix/origin records, including default routes."""
    with text(path) as f:
        for line in f:
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            p, length, origins = line.split()
            net = iplib.ip_network(f'{p}/{length}', strict=True)
            if not re.fullmatch(r'\d+(?:[_,]\d+)*', origins):
                raise ValueError(f'{path}: unexpected origin syntax')
            yield net, origins


def bgp_matches(path, index):
    """Scan a BGP snapshot, retaining longest prefixes and merging equal origins."""
    matches = {}
    n = 0
    for net, origins in parse_bgp_records(path):
        n += 1
        if not net.prefixlen:
            continue
        for ip in index.matching(net):
            add_bgp_match(matches, ip, net, origins)
    if not n:
        raise ValueError(f'{path}: empty BGP feed')
    return matches, n


def add_bgp_match(matches, ip, net, origins):
    """Merge an observed route into the per-IP longest-prefix result."""
    old = matches.get(ip)
    if old is None or net.prefixlen > old[0].prefixlen:
        matches[ip] = (net, set(origins.split('_')))
    elif net.prefixlen == old[0].prefixlen:
        old[1].update(origins.split('_'))


def ioc_ip(value, kind):
    """Extract the literal IP from a supported indicator type.

    Args:
        value: Raw IOC value.
        kind: ip, ipv4, ipv6 or ip:port.

    Returns:
        Canonical IP string on success, otherwise None. Domains are never
        resolved and port information is not used for matching.
    """
    try:
        if kind == 'ip:port':
            host, sep, port = value.rpartition(':')
            if not sep or not port.isdigit() or not 0 <= int(port) <= 65535:
                return None
            return address(host.strip('[]'))
        if kind in {'ip', 'ipv4', 'ipv6'}:
            return address(value)
    except ValueError:
        pass
    return None


def parse_abuse_records(path, kind):
    """Yield (literal IP or None, raw record) for each validated abuse.ch CSV row.

    Domains and URLs are parsed locally, never resolved or contacted.
    Non-IP indicators remain in the source record count.
    """
    fields = (
        'first_seen_utc,ioc_id,ioc_value,ioc_type,threat_type,fk_malware,malware_alias,malware_printable,last_seen_utc,confidence_level,is_compromised,reference,tags,anonymous,reporter'
        if kind == 'threatfox'
        else 'id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter'
    ).split(',')
    with text(path) as f:
        for row in csv.reader(f, skipinitialspace=True):
            if not row or row[0].lstrip().startswith('#'):
                continue
            if [v.strip() for v in row] == fields:
                continue
            if len(row) != len(fields):
                raise ValueError(f'{path}: unexpected CSV field count: {len(row)}')
            r = dict(zip(fields, (v.strip() for v in row)))
            if kind == 'threatfox':
                ip = ioc_ip(r['ioc_value'], r['ioc_type'])
            else:
                try:
                    ip = address(urlsplit(r['url']).hostname or '')
                except ValueError:
                    ip = None
            yield ip, r


def abuse_matches(path, targets, kind):
    """Scan a local IOC snapshot, keeping matching IP-literal records/counts."""
    found = defaultdict(list)
    n = 0
    for ip, record in parse_abuse_records(path, kind):
        n += 1
        if ip in targets:
            found[ip].append(record)
    if not n:
        raise ValueError(f'{path}: empty IOC dataset')
    return found, n


def csv_safe(value):
    """Escape formula-like strings so untrusted feed text is safe in Excel.

    Strings beginning (after whitespace) with =, +, - or @ receive a
    leading apostrophe. Non-string values and other strings are unchanged.
    JSONL uses the original values instead.
    """
    if isinstance(value, str) and value.lstrip().startswith(('=', '+', '-', '@')):
        return "'" + value
    return value


# Fixed publisher endpoints; no target addresses or URLs from feeds are requested.
AUTO_SOURCES = {
    'spamhaus4': ('https://www.spamhaus.org/drop/drop_v4.json', 'jsonl', 'spamhaus'),
    'spamhaus6': ('https://www.spamhaus.org/drop/drop_v6.json', 'jsonl', 'spamhaus'),
    'ipsum': ('https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt', 'txt', 'ipsum'),
    'feodo': ('https://feodotracker.abuse.ch/downloads/ipblocklist.txt', 'txt', 'plain'),
    'dshield': ('https://feeds.dshield.org/feeds/block.txt', 'txt', 'dshield'),
    'blocklist_de': ('https://lists.blocklist.de/lists/all.txt', 'txt', 'plain'),
    'blocklist_de_apache': ('https://lists.blocklist.de/lists/apache.txt', 'txt', 'plain'),
    'blocklist_de_ssh': ('https://lists.blocklist.de/lists/ssh.txt', 'txt', 'plain'),
    'cins_army': ('https://cinsscore.com/list/ci-badguys.txt', 'txt', 'plain'),
    'et_compromised': ('https://rules.emergingthreats.net/blockrules/compromised-ips.txt', 'txt', 'plain'),
    'ip2asn': ('https://api.iptoasn.com/data/ip2asn-combined.tsv.gz', 'gz', 'ip2asn'),
    'aws_ranges': ('https://ip-ranges.amazonaws.com/ip-ranges.json', 'json', 'aws_ranges'),
    'cloudflare4': ('https://www.cloudflare.com/ips-v4', 'txt', 'cidr_context'),
    'cloudflare6': ('https://www.cloudflare.com/ips-v6', 'txt', 'cidr_context'),
    'googlebot': (
        'https://developers.google.com/crawling/ipranges/common-crawlers.json',
        'json',
        'google_ranges',
    ),
    'tor_exit': ('https://check.torproject.org/torbulkexitlist', 'txt', 'cidr_context'),
    'aof_exposure': ('https://www.offensive.agency/api/hosts.csv', 'csv', 'aof_exposure'),
    **{
        f'aof_shodan_{tool}': (
            f'https://raw.githubusercontent.com/brunomarx/artex-and-friends/main/data/{tool}.csv',
            'csv',
            'aof_shodan',
        )
        for tool in ('artex', 'cairn', 'cyberstrikeai')
    },
    'aof_history': (
        'https://raw.githubusercontent.com/CipherCortex/artex-iocs/main/iocs.csv',
        'csv',
        'aof_history',
    ),
    'aof_reported': (
        'https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/iocs/indicators.csv',
        'csv',
        'aof_reported',
    ),
    'threatfox': ('https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip', 'zip', 'threatfox'),
    'urlhaus': ('https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv', 'csv', 'urlhaus'),
}
# Output fields of each context parser. Context never counts as threat evidence.
CONTEXT_FIELDS = {
    'ip2asn': ('range_start', 'range_end', 'asn', 'country_code', 'as_description'),
    'aws_ranges': ('prefix', 'region', 'service', 'network_border_group'),
    'cidr_context': ('prefix',),
    'google_ranges': ('prefix',),
    'aof_exposure': ('tools', 'levels', 'network', 'first_seen', 'last_seen'),
    'aof_shodan': ('first_seen', 'last_seen'),
    'aof_history': ('confidence', 'first_reported'),
}
# Extra output fields of threat feeds that carry more than an address.
FEED_FIELDS = {
    'ipsum': ('list_count',),
    'spamhaus': ('sbl_id', 'rir'),
    'aof_reported': ('framework', 'confidence', 'source', 'reported', 'review_by'),
}
CONTEXT_NAMES = tuple(name for name, (_, _, fmt) in AUTO_SOURCES.items() if fmt in CONTEXT_FIELDS)
AUTO_NAMES = tuple(AUTO_SOURCES) + ('bgp4', 'bgp6')

# Lists from one publisher overlap, so they count once in matched_provider_count.
PROVIDERS = {
    'feed_spamhaus4': 'spamhaus',
    'feed_spamhaus6': 'spamhaus',
    'feed_feodo': 'abuse.ch',
    'local_threatfox': 'abuse.ch',
    'local_urlhaus': 'abuse.ch',
    'feed_blocklist_de': 'blocklist.de',
    'feed_blocklist_de_apache': 'blocklist.de',
    'feed_blocklist_de_ssh': 'blocklist.de',
}


# Sources that publish a single address family.
SOURCE_FAMILY = {
    'feed_spamhaus4': 4,
    'feed_spamhaus6': 6,
    'local_bgp_bgp4': 4,
    'local_bgp_bgp6': 6,
    'network_cloudflare4': 4,
    'network_cloudflare6': 6,
}

# How an address relates to agentic offensive frameworks, strongest first.
AOF_CLASSES = {
    'REPORTED_IN_ATTACK': 'AOF_REPORTED',
    'CONSOLE_SEEN': 'AOF_CONSOLE',
    'CONSOLE_PAST': 'AOF_CONSOLE_PAST',
}

# Which traffic a listing argues for blocking. Feodo, ThreatFox and URLhaus list
# malware servers that infected hosts connect to, not addresses seen attacking.
INBOUND, OUTBOUND = 'INBOUND', 'OUTBOUND'
DIRECTIONS = {
    'feed_ipsum': (INBOUND,),
    'feed_dshield': (INBOUND,),
    'feed_blocklist_de': (INBOUND,),
    'feed_blocklist_de_apache': (INBOUND,),
    'feed_blocklist_de_ssh': (INBOUND,),
    'feed_cins_army': (INBOUND,),
    'feed_et_compromised': (INBOUND,),
    'feed_feodo': (OUTBOUND,),
    'local_threatfox': (OUTBOUND,),
    'local_urlhaus': (OUTBOUND,),
}
# Spamhaus DROP, AOF attack reports and user-supplied lists apply both ways.
BOTH_DIRECTIONS = (INBOUND, OUTBOUND)
# Sources that reveal shared infrastructure where a block would hit third parties.
GUARDS = {4: ('aws_ranges', 'cloudflare4', 'googlebot'), 6: ('aws_ranges', 'cloudflare6', 'googlebot')}
# ThreatFox confidence (0-100) from which one record supports an egress block.
THREATFOX_CONFIRMED = 75
AWS_SHARED_SERVICES = {'CLOUDFRONT', 'CLOUDFRONT_ORIGIN_FACING', 'GLOBALACCELERATOR'}


def provider_count(labels):
    """Count distinct publishers behind matched labels; unmapped labels count alone."""
    return len({PROVIDERS.get(label, label) for label in labels})


class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    """Redirect handler limiting publisher downloads to HTTPS on the same host.

    This prevents forwarding authentication paths to a different host.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Allow HTTPS redirects only to the original request hostname.

        Other arguments and the return value follow urllib's redirect-handler
        interface.

        Raises:
            ValueError: Redirect changes hostname or uses a non-HTTPS scheme.
        """
        if urlsplit(newurl).scheme != 'https' or urlsplit(newurl).hostname != urlsplit(req.full_url).hostname:
            raise ValueError('Redirect outside original HTTPS host rejected')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(HTTPSOnly())


def stream_download(url, path, limit=256 * 1024 * 1024, attempts=3):
    """Stream one HTTPS publisher resource into a local file.

    Args:
        url: Publisher resource URL.
        path: Destination Path, overwritten if already present.
        limit: Maximum downloaded byte count (default 256 MiB).
        attempts: Connections to try when the server closes one early.

    Returns:
        Actual number of bytes written.

    Raises:
        ValueError: Insecure URL, oversized, empty or incomplete response.
        OSError: Transport or local I/O failure.

    Uses a 90-second socket timeout and writes periodic progress to stderr.
    A cut transfer resumes with an HTTP Range request when the server allows
    it, and starts over otherwise.
    """
    if urlsplit(url).scheme != 'https':
        raise ValueError('HTTPS required')
    size = expected = 0
    started = last = time.monotonic()
    with path.open('wb') as f:
        for attempt in range(1, attempts + 1):
            headers = {'User-Agent': f'CTI-Enrichment/{VERSION}', 'Accept-Encoding': 'identity'}
            if size:
                headers['Range'] = f'bytes={size}-'
            try:
                with OPENER.open(urllib.request.Request(url, headers=headers), timeout=90) as response:
                    length = int(response.headers.get('Content-Length') or 0)
                    if size and response.status != 206:
                        # The server ignored the range: start again from zero.
                        f.seek(0)
                        f.truncate()
                        size = 0
                    expected = size + length if length else 0
                    if expected > limit:
                        raise ValueError('Download exceeds size limit')
                    while True:
                        chunk = response.read(256 * 1024)
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > limit:
                            raise ValueError('Download exceeds size limit')
                        f.write(chunk)
                        now = time.monotonic()
                        if now - last >= 5:
                            rate = size * 8 / max(now - started, 1) / 1e6
                            total = f' of {expected / 1e6:.1f}' if expected else ''
                            print(
                                f'  {size / 1e6:.1f}{total} MB | {rate:.2f} Mbps', file=sys.stderr, flush=True
                            )
                            last = now
            except (http.client.IncompleteRead, ConnectionError, TimeoutError):
                pass
            if size and (not expected or size == expected):
                return size
            if attempt < attempts:
                print(
                    f'  connection closed early; retrying ({attempt + 1}/{attempts})',
                    file=sys.stderr,
                    flush=True,
                )
    if not size:
        raise ValueError('Empty download')
    raise ValueError(
        f'connection closed after {size / 1e6:.1f} of {expected / 1e6:.1f} MB, {attempts} attempts'
    )


def discover_bgp(version, day, cache_dir):
    """Select the latest listed CAIDA snapshot on or before a UTC date.

    Args:
        version: IP family, 4 or 6.
        day: Requested UTC date.
        cache_dir: Parent directory for temporary listing files.

    Returns:
        URL of the newest matching snapshot on the first available day.

    Raises:
        ValueError: No matching snapshot in the requested day and three
            preceding calendar days, or invalid listing/download.
        OSError: Transport failure other than a missing (404) folder.

    CAIDA creates a month folder only when its first snapshot is published,
    so a 404 early in a month means "try the previous day", not failure.
    """
    directory, peer = ('routeviews-prefix2as', 'rv2') if version == 4 else ('routeviews6-prefix2as', 'rv6')
    for back in range(4):
        date = day - timedelta(days=back)
        folder = f'https://data.caida.org/datasets/routing/{directory}/{date:%Y/%m}/'
        with tempfile.TemporaryDirectory(dir=cache_dir) as td:
            path = Path(td) / 'index.html'
            try:
                stream_download(folder, path, limit=16 * 1024 * 1024)
            except urllib.error.HTTPError as exc:
                if exc.code != 404:
                    raise
                continue
            html = path.read_text(encoding='utf-8', errors='replace')
        pattern = rf'routeviews-{peer}-{date:%Y%m%d}-\d{{4}}\.pfx2as\.gz'
        candidates = sorted(set(re.findall(pattern, html)))
        if candidates:
            return folder + candidates[-1]
    raise ValueError('No BGP snapshot found within four calendar days')


def indicator_ip(value):
    """Return the canonical IP in an indicator such as "192.0.2.1" or "192.0.2.1:443", else None."""
    for candidate in (value, value.rpartition(':')[0].strip('[]')):
        try:
            return address(candidate)
        except ValueError:
            continue
    return None


def csv_rows(f, required):
    """Iterate a publisher CSV after checking that the columns we rely on exist."""
    reader = csv.DictReader(f)
    if not set(required) <= set(reader.fieldnames or ()):
        raise ValueError('Unexpected CSV header')
    return reader


def parse_feed_records(path, fmt='plain'):
    """Yield normalized indicator networks and source-specific metadata.

    Support plain IP/CIDR, Spamhaus JSON Lines, IPsum address/count and
    DShield address-range formats. Ignore supported comments/metadata and
    reject invalid networks or the default route.

    Yields:
        (ipaddress network, metadata dictionary) pairs.

    Raises:
        ValueError: Malformed feed record or unsupported network value.
    """
    if fmt == 'aof_reported':
        fields = FEED_FIELDS[fmt]
        with text(path) as f:
            for row in csv_rows(f, ('type', 'value', *fields)):
                # Low confidence there means an exposed console, which is context.
                if row['type'] in ('ipv4', 'ipv6') and row['confidence'] in ('medium', 'high'):
                    net = unmap_network(iplib.ip_network(row['value'].strip(), strict=False))
                    yield (
                        net,
                        {**{k: row[k] for k in fields}, 'framework': row['framework'].replace(' ', '|')},
                    )
        return
    with text(path) as f:
        for line in f:
            v = line.strip()
            if not v or v.startswith(('#', ';', '%')):
                continue
            attrs = {}
            if fmt == 'spamhaus':
                record = json.loads(v)
                if 'cidr' not in record:
                    if 'timestamp' in record or 'copyright' in record:
                        continue
                    raise ValueError('Unexpected Spamhaus record')
                v = record['cidr']
                attrs = {'sbl_id': record.get('sblid'), 'rir': record.get('rir')}
            elif fmt == 'ipsum':
                bits = v.split()
                if len(bits) != 2 or not bits[1].isdigit():
                    raise ValueError('Unexpected IPsum record')
                v = bits[0]
                attrs = {'list_count': int(bits[1])}
            elif fmt == 'dshield':
                # Start IP, end IP, prefix length, counts and metadata.
                parts = v.split()
                if len(parts) >= 3 and parts[0].lower() in ('start', 'startip', 'start_ip'):
                    continue
                if len(parts) < 3 or not parts[2].isdigit():
                    raise ValueError('Unexpected DShield record')
                v = parts[0] + '/' + parts[2]
                net = iplib.ip_network(v, strict=True)
                if iplib.ip_address(parts[1]) != net.broadcast_address:
                    raise ValueError('DShield range mismatch')
            else:
                v = v.split('#', 1)[0].strip()
            if not v:
                continue
            net = unmap_network(iplib.ip_network(v, strict=True))
            if net.prefixlen == 0:
                raise ValueError('Default route not accepted as threat indicator')
            yield net, attrs


def validate_download(path, fmt):
    """Parse an entire downloaded dataset before committing it to cache.

    Args:
        path: Temporary downloaded dataset.
        fmt: Registered parser identifier.

    Returns:
        Number of parsed records; no IP matches are required.

    Raises:
        ValueError: Empty or malformed dataset. Header-only feeds are
            treated as unavailable rather than as a negative finding.
    """
    empty = PrefixIndex([])
    if fmt in ('threatfox', 'urlhaus'):
        return abuse_matches(path, set(), fmt)[1]
    if fmt == 'bgp':
        return bgp_matches(path, empty)[1]
    if fmt in CONTEXT_FIELDS:
        return context_matches(path, empty, fmt)[1]
    count = sum(1 for _ in parse_feed_records(path, fmt))
    # A header-only feed may be valid, but cannot be distinguished reliably
    # from a truncated response for all publishers. Fail closed.
    if not count:
        raise ValueError('Empty indicator feed')
    return count


def cache_age(record):
    """Calculate elapsed hours since a record's UTC retrieval timestamp.

    Return None when the timestamp is missing, invalid, naive or in
    the future. This measures retrieval age, not observation age.
    """
    try:
        when = datetime.fromisoformat(record['fetched_utc'])
        if when.tzinfo is None:
            return None
        age = (datetime.now(timezone.utc) - when).total_seconds() / 3600
        return age if age >= 0 else None
    except (KeyError, ValueError, TypeError):
        return None


def freshness(record, max_hours, pinned=False):
    """Describe the cache age against a configurable retrieval-age limit.

    Args:
        record: Snapshot metadata with fetched_utc, when available.
        max_hours: Maximum acceptable retrieval age in hours.
        pinned: Whether a historical BGP date was explicitly selected.

    Returns:
        Dictionary with cache_age_hours, freshness and max_age_hours.
        Freshness is FRESH, STALE, UNKNOWN or PINNED_DATE.
    """
    age = cache_age(record)
    state = 'PINNED_DATE' if pinned else 'UNKNOWN' if age is None else 'STALE' if age > max_hours else 'FRESH'
    return {
        'cache_age_hours': round(age, 3) if age is not None else None,
        'freshness': state,
        'max_age_hours': max_hours,
    }


def publisher_date(path, fmt):
    """Read the publisher's own update time from a snapshot, if it has one.

    Supports Spamhaus metadata, AWS createDate and "Last updated" style
    comment headers (abuse.ch, IPsum, DShield). Times without an offset are
    read as UTC. Returns an aware UTC datetime, or None when absent or
    unparseable: an unknown date must never fail an otherwise valid feed.
    """

    def stamp(value):
        """Parse ISO 8601 or RFC 2822 text as an aware UTC datetime."""
        value = re.sub(r'\s*(?:UTC|\(UTC\)|Z)$', '', value.strip())
        try:
            when = datetime.fromisoformat(value)
        except ValueError:
            when = parsedate_to_datetime(value)
        return when.replace(tzinfo=when.tzinfo or timezone.utc).astimezone(timezone.utc)

    try:
        with text(path) as f:
            if fmt == 'aws_ranges':
                return datetime.strptime(json.load(f)['createDate'], '%Y-%m-%d-%H-%M-%S').replace(
                    tzinfo=timezone.utc
                )
            if fmt == 'google_ranges':
                return stamp(json.load(f)['creationTime'])
            if fmt in ('aof_exposure', 'aof_shodan'):
                return stamp(max(row['last_seen'] for row in csv.DictReader(f)))
            if fmt == 'spamhaus':
                for line in f:
                    if '"timestamp"' in line:
                        return datetime.fromtimestamp(json.loads(line)['timestamp'], timezone.utc)
                return None
            if fmt not in ('plain', 'cidr_context', 'ipsum', 'dshield', 'threatfox', 'urlhaus'):
                return None
            for line in f:
                if line.strip() and not line.startswith('#'):
                    return None
                found = re.match(r'#\s*(?:last\s+)?updated?\s*:\s*([^#]+)', line, re.I)
                if found:
                    return stamp(found[1])
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, OSError):
        pass
    return None


def snapshot_date(filename):
    """Read the UTC time in a CAIDA file name, or None if it has none."""
    found = re.search(r'-(\d{8}-\d{4})\.pfx2as', filename or '')
    try:
        return datetime.strptime(found[1], '%Y%m%d-%H%M').replace(tzinfo=timezone.utc) if found else None
    except ValueError:
        return None


def publisher_freshness(path, record, max_hours, pinned=False):
    """Describe how old the publisher's content already was when fetched.

    This complements freshness(), which only measures time since download.
    Comparing against fetched_utc, not the current time, keeps replays stable.
    CAIDA files carry no internal date, so their recorded name supplies it.
    State is FRESH, STALE, UNKNOWN (no publisher date or retrieval time), or
    PINNED_DATE when an old BGP snapshot was requested on purpose.
    """
    published = publisher_date(path, record['format']) or snapshot_date(record.get('snapshot_filename'))
    age = None
    if published is not None and record.get('fetched_utc'):
        try:
            fetched = datetime.fromisoformat(record['fetched_utc'])
            # Small negative ages are clock skew between publisher and host.
            age = max(0.0, (fetched - published).total_seconds() / 3600)
        except (ValueError, TypeError):
            pass
    return {
        'publisher_updated_utc': published.isoformat() if published else None,
        'publisher_age_hours': round(age, 3) if age is not None else None,
        'publisher_freshness': (
            'UNKNOWN' if age is None else 'PINNED_DATE' if pinned else 'STALE' if age > max_hours else 'FRESH'
        ),
        'max_publisher_age_hours': max_hours,
    }


def parse_context_records(path, fmt):
    """Yield (start, end, attributes) for any parser named in CONTEXT_FIELDS.

    Bounds are inclusive ipaddress objects of the same address family. AWS
    records preserve overlapping service ranges and all original attributes
    present. Invalid ranges fail rather than generating negative evidence.
    """
    if fmt == 'cidr_context':
        for net, _ in parse_feed_records(path):
            yield net.network_address, net.broadcast_address, {'prefix': str(net)}
        return
    with text(path) as f:
        if fmt == 'google_ranges':
            for item in json.load(f)['prefixes']:
                net = iplib.ip_network(item.get('ipv4Prefix') or item.get('ipv6Prefix'), strict=True)
                yield net.network_address, net.broadcast_address, {'prefix': str(net)}
        elif fmt in ('aof_exposure', 'aof_shodan'):
            for row in csv_rows(f, ('ip', *CONTEXT_FIELDS[fmt])):
                ip = iplib.ip_address(address(row['ip']))
                yield ip, ip, {k: row[k] for k in CONTEXT_FIELDS[fmt] if row[k]}
        elif fmt == 'aof_history':
            for row in csv_rows(f, ('indicator', *CONTEXT_FIELDS[fmt])):
                found = indicator_ip(row['indicator'])
                if found:
                    ip = iplib.ip_address(found)
                    yield ip, ip, {k: row[k] for k in CONTEXT_FIELDS[fmt] if row[k]}
        elif fmt == 'ip2asn':
            for line in f:
                if not line.strip() or line.startswith('#'):
                    continue
                parts = line.rstrip('\r\n').split('\t', 4)
                if len(parts) != 5 or not parts[2].isdigit():
                    raise ValueError('Unexpected IPtoASN TSV row')
                lo, hi = iplib.ip_address(parts[0]), iplib.ip_address(parts[1])
                if lo.version != hi.version or int(lo) > int(hi):
                    raise ValueError('Invalid address range')
                yield (
                    lo,
                    hi,
                    dict(zip(('range_start', 'range_end', 'asn', 'country_code', 'as_description'), parts)),
                )
        elif fmt == 'aws_ranges':
            data = json.load(f)
            if not isinstance(data.get('prefixes'), list) or not isinstance(data.get('ipv6_prefixes'), list):
                raise ValueError('Unexpected AWS range JSON')
            for item in data['prefixes'] + data['ipv6_prefixes']:
                net = iplib.ip_network(item.get('ip_prefix') or item.get('ipv6_prefix'), strict=True)
                attrs = {'prefix': str(net)}
                attrs.update(
                    {k: str(item[k]) for k in ('region', 'service', 'network_border_group') if k in item}
                )
                yield net.network_address, net.broadcast_address, attrs
        else:
            raise ValueError('Unknown network context parser')


def context_matches(path, index, fmt):
    """Scan network context ranges and aggregate all matching attributes."""
    found = defaultdict(lambda: defaultdict(set))
    n = 0
    for lo, hi, attrs in parse_context_records(path, fmt):
        n += 1
        for ip in index.matching_range(lo, hi):
            for k, v in attrs.items():
                found[ip][k].add(v)
    if not n:
        raise ValueError('Empty network context dataset')
    return found, n


# Change this revision whenever the persisted parser or index semantics change.
INDEX_REVISION = '2'


def indexed_records(path, fmt):
    """Yield one record's CIDR cover and payload for a persistent source index.

    IPtoASN intervals are decomposed into disjoint CIDRs, preserving inclusive
    boundaries and overlapping independent records. Non-IP IOC records and
    BGP default routes contribute to the original record count but no keys.
    """
    if fmt == 'bgp':
        for net, origins in parse_bgp_records(path):
            yield ((net,) if net.prefixlen else ()), [str(net), origins]
    elif fmt in CONTEXT_FIELDS:
        for lo, hi, attrs in parse_context_records(path, fmt):
            yield iplib.summarize_address_range(lo, hi), attrs
    elif fmt in ('threatfox', 'urlhaus'):
        for ip, record in parse_abuse_records(path, fmt):
            yield ((iplib.ip_network(ip),) if ip is not None else ()), record
    else:
        for net, attrs in parse_feed_records(path, fmt):
            yield (net,), [str(net), attrs]


class SnapshotIndex:
    """Persistent, rebuildable SQLite indexes keyed by raw SHA-256 and format.

    Each database is derived exclusively from a verified local snapshot;
    original source bytes remain the replay authority. Build into a private
    temporary file and atomically publish only after successful ingestion.
    SQLite BLOB keys represent both IPv4 and IPv6 without integer overflow.
    Query-only runs open the snapshot read-only and join locally generated
    candidate prefix keys through a temporary table. Target IPs are not
    persisted in these indexes or transmitted externally.

    This is a trusted local cache, not a signed database. Delete/rebuild it
    if local integrity is in doubt. Old snapshots remain for replay.
    """

    def __init__(self, root, rebuild=False):
        """Set the derived-index directory and optional forced rebuild policy."""
        self.root = Path(root) / ('indexes-v' + INDEX_REVISION)
        self.root.mkdir(parents=True, exist_ok=True)
        self.rebuild = rebuild
        self.used = {}

    def _build(self, path, fmt, digest, dest):
        """Stream a full snapshot into an atomic indexed database."""
        with atomic_destination(dest) as tmp:
            db = sqlite3.connect(tmp)
            try:
                # The database is disposable until the final atomic rename.
                db.execute('PRAGMA journal_mode=OFF')
                db.execute('PRAGMA synchronous=OFF')
                db.execute('PRAGMA temp_store=MEMORY')
                db.execute('PRAGMA cache_size=-32768')
                db.executescript("""
                    CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                    CREATE TABLE evidence(
                        family INTEGER NOT NULL,
                        bits INTEGER NOT NULL,
                        prefix BLOB NOT NULL,
                        ordinal INTEGER NOT NULL,
                        payload TEXT NOT NULL,
                        PRIMARY KEY(family,bits,prefix,ordinal)
                    ) WITHOUT ROWID;
                """)
                record_count = 0
                key_count = 0
                lengths = defaultdict(set)
                batch = []
                for record_count, (networks, attrs) in enumerate(indexed_records(path, fmt), 1):
                    payload = None
                    for net in networks:
                        if payload is None:
                            payload = json.dumps(attrs, ensure_ascii=False, separators=(',', ':'))
                        batch.append(
                            (net.version, net.prefixlen, net.network_address.packed, record_count, payload)
                        )
                        lengths[net.version].add(net.prefixlen)
                        key_count += 1
                        if len(batch) >= 8192:
                            db.executemany('INSERT INTO evidence VALUES (?,?,?,?,?)', batch)
                            batch.clear()
                if batch:
                    db.executemany('INSERT INTO evidence VALUES (?,?,?,?,?)', batch)
                if not record_count:
                    raise ValueError(f'{path}: empty indexed source')
                # Manual sources might have changed since their initial hash.
                if sha(path) != digest:
                    raise ValueError(f'{path}: source changed during index construction')
                info = {
                    'revision': INDEX_REVISION,
                    'format': fmt,
                    'sha256': digest,
                    'records': record_count,
                    'keys': key_count,
                    'lengths': {str(k): sorted(v) for k, v in lengths.items()},
                }
                db.execute("INSERT INTO metadata VALUES ('source', ?)", (json.dumps(info),))
                db.commit()
            finally:
                db.close()

    @contextmanager
    def _open(self, path, fmt, digest):
        """Open or build a compatible snapshot, refusing invalid metadata."""
        dest = self.root / f'{fmt}-{digest}.sqlite3'
        cache_key = (fmt, digest)
        status = 'HIT'
        if not dest.is_file() or (self.rebuild and cache_key not in self.used):
            print(f'Indexing {fmt}...', file=sys.stderr, flush=True)
            self._build(path, fmt, digest, dest)
            status = 'BUILT'
        db = sqlite3.connect(dest.resolve().as_uri() + '?mode=ro', uri=True)
        try:
            row = db.execute("SELECT value FROM metadata WHERE key='source'").fetchone()
            info = json.loads(row[0]) if row else {}
            if (
                info.get('revision') != INDEX_REVISION
                or info.get('format') != fmt
                or info.get('sha256') != digest
                or not isinstance(info.get('records'), int)
                or info['records'] <= 0
                or not isinstance(info.get('keys'), int)
                or info['keys'] < 0
                or not isinstance(info.get('lengths'), dict)
                or any(
                    v not in ('4', '6')
                    or not isinstance(bits, list)
                    or any(not isinstance(b, int) or not 0 <= b <= (32 if v == '4' else 128) for b in bits)
                    for v, bits in info.get('lengths', {}).items()
                )
            ):
                raise ValueError(f'Invalid derived index {dest.name}; rerun with --rebuild-index')
            self.used[cache_key] = {
                'status': status,
                'file': dest.name,
                'bytes': dest.stat().st_size,
                'records': info['records'],
                'keys': info['keys'],
            }
            log(f'[index:{fmt}] {status} | {info["records"]} records')
            yield db, info
        finally:
            db.close()

    def match(self, path, fmt, digest, ips):
        """Correlate targets using an indexed snapshot, as the scan engine would.

        Generate only the prefix lengths actually present in the source.
        A bounded TEMP table of candidate keys drives indexed lookups, with
        no full source scan. Each IPtoASN interval is covered by disjoint
        CIDRs, so a given source record can match a given IP only once.
        """
        if fmt == 'bgp':
            found = {}
        elif fmt in CONTEXT_FIELDS:
            found = defaultdict(lambda: defaultdict(set))
        elif fmt in ('threatfox', 'urlhaus'):
            found = defaultdict(list)
        else:
            found = defaultdict(set)
        details = defaultdict(lambda: defaultdict(set))
        with self._open(path, fmt, digest) as (db, info):
            db.execute('PRAGMA temp_store=MEMORY')
            db.execute(
                'CREATE TEMP TABLE candidates(target INTEGER, family INTEGER, bits INTEGER, prefix BLOB)'
            )
            for base in range(0, len(ips), 512):
                subset = ips[base : base + 512]

                def candidate_rows():
                    """Generate packed prefix keys for this batch of canonical addresses."""
                    for idx, ip in enumerate(subset):
                        a = iplib.ip_address(ip)
                        width = a.max_prefixlen
                        value = int(a)
                        for bits in info['lengths'].get(str(a.version), []):
                            shift = width - bits
                            yield (
                                idx,
                                a.version,
                                bits,
                                ((value >> shift) << shift).to_bytes(width // 8, 'big'),
                            )

                db.executemany('INSERT INTO candidates VALUES (?,?,?,?)', candidate_rows())
                # CROSS JOIN deliberately preserves the TEMP table as the outer
                # loop; the composite primary key supplies each exact lookup.
                for idx, raw in db.execute("""
                    SELECT c.target, e.payload FROM candidates c
                    CROSS JOIN evidence e
                    WHERE e.family=c.family AND e.bits=c.bits AND e.prefix=c.prefix
                """):
                    ip = subset[idx]
                    payload = json.loads(raw)
                    if fmt == 'bgp':
                        net, origins = payload
                        add_bgp_match(found, ip, iplib.ip_network(net), origins)
                    elif fmt in CONTEXT_FIELDS:
                        for k, v in payload.items():
                            found[ip][k].add(v)
                    elif fmt in ('threatfox', 'urlhaus'):
                        found[ip].append(payload)
                    else:
                        net, attrs = payload
                        found[ip].add(net)
                        for k, v in attrs.items():
                            if v not in (None, ''):
                                details[ip][k].add(str(v))
                db.execute('DELETE FROM candidates')
        if fmt in ('bgp', 'threatfox', 'urlhaus') or fmt in CONTEXT_FIELDS:
            return found, info['records']
        return found, info['records'], details


class Cache:
    """Manage content-addressed publisher datasets and retrieval metadata.

    Each source has a JSON sidecar pointing to a SHA-256-named file.
    Acquisition verifies cached bytes, validates new downloads before
    publication, and distinguishes freshness, offline hits and fallbacks.
    Historical snapshot files are retained for exact-manifest replay.
    """

    def __init__(self, args):
        """Initialize the cache directory and lazy credential state.

        Args:
            args: Parsed CLI namespace containing cache and refresh policies.
        """
        self.root = args.cache_dir.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.args = args
        self.key = None

    def replay(self, name, ext, fmt):
        """Resolve the exact snapshot recorded in a previous manifest.

        Args:
            name: Automatic source identifier.
            ext: Expected cache filename extension.
            fmt: Expected parser identifier.

        Returns:
            Tuple (verified local Path, metadata), marked REPLAY.

        Raises:
            ValueError: Missing, incompatible or checksum-invalid snapshot.

        Does not access the network or select a newer snapshot.
        """
        label = auto_label(name)
        previous = self.args.replay_data
        record = previous.get('sources', {}).get(label)
        if not record or 'cache_status' not in record:
            raise ValueError('Source not available as an automatic snapshot in the replay manifest')
        digest = record.get('sha256', '')
        basename = record.get('file', '')
        pattern = rf'{re.escape(name)}(?:_\d{{4}}-\d{{2}}-\d{{2}})?-{re.escape(digest)}\.{re.escape(ext)}'
        if (
            record.get('format') != fmt
            or not re.fullmatch(r'[a-f0-9]{64}', digest)
            or not re.fullmatch(pattern, basename)
        ):
            raise ValueError('Invalid snapshot metadata in replay manifest')
        path = self.root / basename
        if not path.resolve().is_relative_to(self.root) or not path.is_file() or sha(path) != digest:
            raise ValueError('Replay snapshot missing or checksum mismatch')
        max_age = self.args.source_max_ages.get(name, self.args.max_age_hours)
        # A pinned replay still reports actual cache age.
        return path, {**record, **freshness(record, max_age), 'cache_status': 'REPLAY', 'replay_pinned': True}

    def describe(self, exc):
        """Explain a failed download or parse without revealing the API key."""
        detail = ' '.join(str(exc).split())[:200]
        for secret in {self.key, quote(self.key or '', safe='')} - {None, ''}:
            detail = detail.replace(secret, '***')
        code = getattr(exc, 'code', None)
        kind = f'HTTP {code}' if isinstance(code, int) else type(exc).__name__
        return f'{kind}: {detail}' if detail and detail != kind else kind

    def acquire(self, name, template, ext, fmt, day=None):
        """Return a verified cached or newly fetched automatic dataset.

        Args:
            name: Source identifier.
            template: Fixed publisher URL template.
            ext: Cache file extension.
            fmt: Parser identifier.
            day: Optional historical BGP date.

        Returns:
            Tuple (local Path, metadata) recording the acquisition outcome.

        Raises:
            ValueError: No eligible snapshot is available. Stale verified
                snapshots may be returned only in offline or fallback modes.
        """
        if getattr(self.args, 'replay_data', None) is not None:
            return self.replay(name, ext, fmt)
        label = name + ('_' + day.isoformat() if day else '')
        side = self.root / (label + '.json')
        cached = None
        max_age = self.args.source_max_ages.get(name, self.args.max_age_hours)
        if side.exists():
            try:
                record = json.loads(side.read_text())
                if record['format'] != fmt or not re.fullmatch(r'[a-f0-9]{64}', record['sha256']):
                    raise ValueError('Invalid cache metadata')
                path = self.root / (label + '-' + record['sha256'] + '.' + ext)
                if sha(path) != record['sha256']:
                    raise ValueError('Cache checksum mismatch')
                # Cached bytes have already been validated at acquisition. The
                # enrichment pass parses them again; do not parse a third time.
                cached = (path, {**record, **freshness(record, max_age, bool(day))})
            except (OSError, ValueError, KeyError, TypeError):
                pass
        if cached:
            path, record = cached
            if self.args.offline or (
                not self.args.refresh and record['freshness'] in {'FRESH', 'PINNED_DATE'}
            ):
                status = 'HIT' if record['freshness'] in {'FRESH', 'PINNED_DATE'} else 'STALE_OFFLINE'
                return path, {**record, 'cache_status': status}
        if self.args.offline:
            raise ValueError('Missing or invalid cached source')
        try:
            return self.fetch(name, label, side, template, ext, fmt, day, max_age)
        except Exception as exc:
            if cached and self.args.stale_if_error:
                path, record = cached
                # Never log URLs from transport errors, which can contain keys.
                return path, {**record, 'cache_status': 'FALLBACK', 'refresh_error': type(exc).__name__}
            if isinstance(exc, ValueError):
                raise
            raise ValueError('Acquisition failed: ' + type(exc).__name__) from None

    def fetch(self, name, label, side, template, ext, fmt, day, max_age):
        """Download, validate, hash and commit a new publisher snapshot.

        Args:
            name: Automatic source identifier.
            label: Cache key, optionally including a historical date.
            side: Metadata sidecar Path.
            template: Publisher URL template.
            ext: Cache file extension.
            fmt: Parser identifier.
            day: Requested historical BGP date, if any.
            max_age: Retrieval-age threshold in hours.

        Returns:
            Tuple (content-addressed Path, retrieval and validation metadata).

        Uses ABUSECH_AUTH_KEY only for authenticated publisher URLs; recorded
        URLs retain the placeholder rather than the credential. Transport
        and parser errors in the download path are sanitized.
        """
        if fmt == 'bgp':
            version = int(name[-1])
            template = discover_bgp(version, day or datetime.now(timezone.utc).date(), self.root)
        url = template
        if '{key}' in template:
            if self.key is None:
                self.key = os.environ.get('ABUSECH_AUTH_KEY', '').strip()
            if not self.key:
                raise ValueError('ABUSECH_AUTH_KEY not available')
            url = template.replace('{key}', quote(self.key, safe=''))
        print(f'Downloading {name}...', file=sys.stderr, flush=True)
        with tempfile.TemporaryDirectory(dir=self.root, prefix='.partial-') as td:
            path = Path(td) / ('dataset.' + ext)
            try:
                size = stream_download(url, path)
                records = validate_download(path, fmt)
            except Exception as exc:
                raise ValueError(self.describe(exc)) from None
            digest = sha(path)
            dest = self.root / (label + '-' + digest + '.' + ext)
            record = {
                'url': template,
                'sha256': digest,
                'bytes': size,
                'records': records,
                'fetched_utc': utc(),
                'format': fmt,
                'cache_status': 'DOWNLOADED',
            }
            if fmt == 'bgp':
                record['snapshot_filename'] = template.rsplit('/', 1)[-1]
            path.replace(dest)
            tmp = Path(td) / 'meta.json'
            tmp.write_text(json.dumps(record, indent=2))
            tmp.replace(side)
        return dest, {**record, **freshness(record, max_age, bool(day))}


def auto_label(name):
    """Map an automatic source name to its output and manifest prefix."""
    return (
        'local_' + name
        if name in ('threatfox', 'urlhaus')
        else 'local_bgp_' + name
        if name in ('bgp4', 'bgp6')
        else 'network_' + name
        if name in CONTEXT_NAMES
        else 'feed_' + name
    )


def acquire_auto(args):
    """Acquire the requested automatic sources and register local paths.

    Args:
        args: Parsed CLI namespace. Source lists and fields are updated
            with the local paths of successfully acquired datasets.

    Returns:
        Tuple (source_metadata, unavailable_sources, parser_formats).

    Raises:
        ValueError: Invalid replay selection/override or an unavailable
            automatic source when strict-downloads is enabled.
    """
    sources = {}
    failures = {}
    formats = {}
    cache = Cache(args)
    selected = args.auto_source or AUTO_NAMES
    if args.replay_data is not None:
        labels = {auto_label(name): name for name in AUTO_NAMES}
        previous = args.replay_data
        available = [
            labels[label]
            for label, record in previous.get('sources', {}).items()
            if label in labels and 'cache_status' in record
        ]
        missed = [labels[label] for label in previous.get('unavailable_sources', {}) if label in labels]
        selected = args.auto_source or (available + missed)
        if not selected:
            raise ValueError('Replay manifest contains no automatic sources')
    manual = {name for name, _ in args.feed}
    if args.replay_data is not None:
        overrides = manual | {name for name, _ in args.bgp}
        if args.threatfox:
            overrides.add('threatfox')
        if args.urlhaus:
            overrides.add('urlhaus')
        if overrides.intersection(selected):
            raise ValueError('Manual source overrides conflict with the replay snapshot selection')
    for name in dict.fromkeys(selected):
        if (
            name in manual
            or (name == 'threatfox' and args.threatfox)
            or (name == 'urlhaus' and args.urlhaus)
            or any(name == n for n, _ in args.bgp)
        ):
            continue
        label = auto_label(name)
        try:
            if name in ('bgp4', 'bgp6'):
                path, record = cache.acquire(name, '', 'gz', 'bgp', args.bgp_date)
                args.bgp.append((name, path))
            else:
                url, ext, fmt = AUTO_SOURCES[name]
                path, record = cache.acquire(name, url, ext, fmt)
                if name in ('threatfox', 'urlhaus'):
                    setattr(args, name, path)
                elif fmt in CONTEXT_FIELDS:
                    args.network_sources.append((name, path, fmt))
                else:
                    args.feed.append((name, path))
                    formats[name] = fmt
            record = {
                **record,
                # Snapshots fetched with --bgp-date are cached as NAME_YYYY-MM-DD-...
                **publisher_freshness(
                    path, record, args.max_publisher_age_hours, pinned=path.name.startswith(name + '_')
                ),
            }
            # A replay must repeat the original decision, not age with the clock.
            if args.replay_data is None or 'evidence_stale' not in record:
                record['evidence_stale'] = (
                    record['freshness'] in ('STALE', 'UNKNOWN') or record['publisher_freshness'] == 'STALE'
                )
            sources[label] = record
            log(f'[{name}] {record["cache_status"]} | {record["freshness"]}')
        except Exception as exc:
            # Credential-bearing transport errors are sanitized by acquire().
            reason = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
            failures[label] = {'status': 'UNAVAILABLE', 'reason': reason}
            log(f'[{name}] unavailable: {reason}')
    if failures and args.strict_downloads:
        detail = '; '.join(f'{k} ({v["reason"]})' for k, v in failures.items())
        raise ValueError(f'Requested sources unavailable: {detail}')
    return sources, failures, formats


def nonnegative_hours(value):
    """Validate a finite nonnegative duration for cache-age CLI options.

    Raises argparse.ArgumentTypeError for malformed or negative values.
    """
    try:
        n = float(value)
        if not math.isfinite(n) or n < 0:
            raise ValueError
        return n
    except ValueError:
        raise argparse.ArgumentTypeError('Expected a finite non-negative number of hours') from None


def positive_int(value):
    """Validate a positive integer CLI option."""
    try:
        n = int(value)
        if n < 1:
            raise ValueError
        return n
    except ValueError:
        raise argparse.ArgumentTypeError('Expected a positive integer') from None


def feed_format(value):
    """Parse a manual feed parser override as NAME=FORMAT.

    Returns a lowercase name and one supported feed-format identifier.
    Raises argparse.ArgumentTypeError for malformed input.
    """
    name, sep, fmt = value.partition('=')
    if (
        not sep
        or not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_]*', name)
        or fmt not in {'plain', 'spamhaus', 'ipsum', 'dshield'}
    ):
        raise argparse.ArgumentTypeError('Expected NAME=plain|spamhaus|ipsum|dshield')
    return name.lower(), fmt


def source_age(value):
    """Parse AUTO_SOURCE=HOURS into a source-specific cache-age policy.

    Raises argparse.ArgumentTypeError for unknown sources/invalid durations.
    """
    name, sep, hours = value.partition('=')
    if not sep or name not in AUTO_NAMES:
        raise argparse.ArgumentTypeError('Expected AUTO_SOURCE=HOURS')
    return name, nonnegative_hours(hours)


@contextmanager
def atomic_destination(path):
    """Yield a sibling temporary file and atomically replace the destination.

    The destination is replaced only if the context exits successfully.
    The temporary file is removed on failure; parent directories are
    created as needed. Atomicity applies to this single file, not to an
    output/manifest pair.

    Yields:
        Path to the temporary destination.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    os.close(fd)
    tmp = Path(temp)
    try:
        yield tmp
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


TABLE_COLUMNS = {
    'ip': 'IP',
    'block_suggestion': 'SUGGESTION',
    'block_reasons': 'REASONS',
    'aof_tools': 'AOF',
    'network_ip2asn_country_code': 'CC',
    'network_ip2asn_asn': 'ASN',
    'network_ip2asn_as_description': 'NETWORK',
}
# Values that carry no finding; hidden when one address is shown in full.
QUIET_VALUES = {'', 'False', '0', 'UNAVAILABLE', 'NOT_APPLICABLE'}


def printable(value, width=48):
    """Return feed text safe for a terminal: no control characters, bounded width."""
    clean = ''.join(c if c.isprintable() else ' ' for c in str(value))
    return clean if len(clean) <= width else clean[: width - 3] + '...'


def format_table(records, columns, detailed):
    """Render rows for people: aligned columns, or one finding per line for a single IP."""
    if detailed and records:
        shown = {
            k: v
            # The decision first, then the evidence behind it.
            for k, v in sorted(records[0].items(), key=lambda x: (x[0] != 'ip', x[0][:6] != 'block_'))
            if str(v) not in QUIET_VALUES and not str(v).startswith(('NO_MATCH_IN_SNAP', 'NOT_OBSERVED'))
        }
        width = max(map(len, shown))
        return [f'{k:<{width}}  {printable(v, 160)}' for k, v in shown.items()]
    table = [[TABLE_COLUMNS.get(c, c) for c in columns]]
    table += [[printable(row[c]) for c in columns] for row in records]
    widths = [max(map(len, cells)) for cells in zip(*table)]
    return ['  '.join(f'{v:<{w}}' for v, w in zip(line, widths)).rstrip() for line in table]


def select_columns(patterns, available):
    """Resolve --columns names and wildcards, keeping ip first.

    Raises:
        ValueError: A name or wildcard matches no output column.
    """
    chosen = ['ip']
    for pattern in patterns:
        found = fnmatch.filter(available, pattern)
        if not found:
            raise ValueError(f'--columns: no column matches {pattern!r}')
        chosen += [c for c in found if c not in chosen]
    return chosen


def write_output(path, records, columns, output_format, detailed=False):
    """Serialize the ordered result rows and hash the written bytes.

    Args:
        path: Destination Path.
        records: Sequence of dictionaries; may be empty after filtering.
        columns: Column names to write, in order.
        output_format: csv, jsonl or table.
        detailed: Let table show every finding when there is a single row.

    Returns:
        SHA-256 digest of the written output.

    CSV uses UTF-8 with BOM and escapes formula-like values; JSONL uses
    UTF-8 and preserves value types and strings. table is for reading only.
    """
    with path.open('w', encoding='utf-8-sig' if output_format == 'csv' else 'utf-8', newline='') as f:
        if output_format == 'jsonl':
            for row in records:
                picked = {c: row[c] for c in columns}
                f.write(json.dumps(picked, ensure_ascii=False, separators=(',', ':')) + '\n')
        elif output_format == 'table':
            f.writelines(line + '\n' for line in format_table(records, columns, detailed))
        else:
            writer = csv.DictWriter(f, fieldnames=columns, extrasaction='ignore')
            writer.writeheader()
            writer.writerows({k: csv_safe(v) for k, v in row.items()} for row in records)
    return sha(path)


def summary_lines(manifest, files):
    """Describe a finished run in a few lines; the manifest holds the full detail."""
    summary = manifest['summary']
    short = re.compile(r'^(?:feed_|report_|network_|local_bgp_|local_)')
    counts = ', '.join(f'{n:,} {k}' for k, n in sorted(summary['block_suggestion'].items()))
    total = summary['available_threat_sources'] + summary['unavailable_threat_sources']
    lines = [
        f'{summary["unique_ips"]:,} IP{"s" * (summary["unique_ips"] > 1)}: {counts}',
        f'Threat sources: {summary["available_threat_sources"]} of {total} available',
    ]
    if summary['aof_class']:
        found = ', '.join(
            f'{summary["aof_class"][k]:,} {k}' for k in AOF_CLASSES if k in summary['aof_class']
        )
        lines.append(f'Agentic frameworks: {found}')
    for label, failure in manifest['unavailable_sources'].items():
        lines.append(f'Unavailable: {short.sub("", label)} ({failure["reason"]})')
    for label in summary['publisher_stale_sources']:
        updated = manifest['sources'][label]['publisher_updated_utc'][:10]
        lines.append(f'WARNING: {short.sub("", label)} has not been updated by its publisher since {updated}')
    old = [k for k, v in manifest['sources'].items() if v.get('freshness') == 'STALE' and 'cache_status' in v]
    if old:
        lines.append(
            f'WARNING: {len(old)} sources come from an old cache and do not support blocking; use --refresh'
        )
    if summary['unique_ips'] > 1:
        for net in [n for n in manifest['networks'] if n['ips'] > 1][:3]:
            lines.append(
                f'Network: AS{net["asn"]} {printable(net["as_description"])}, '
                f'{net["ips"]:,} IPs, {net["block_candidates"]:,} candidates'
            )
    return lines + [f'{name}: {path}' for name, path in files if path and path != Path('-')]


IOC_FIELDS = {
    'threatfox': (
        'ioc_id',
        'ioc_type',
        'threat_type',
        'malware_printable',
        'first_seen_utc',
        'last_seen_utc',
        'confidence_level',
        'is_compromised',
        'reporter',
        'tags',
    ),
    'urlhaus': ('id', 'dateadded', 'last_online', 'url_status', 'threat', 'tags', 'reporter'),
}


def auto_fields(label):
    """Return the source-specific value suffixes used for unavailable feeds.

    This keeps automatic-source columns present when acquisition fails.
    The status suffix is set separately by the caller.
    """
    if label.startswith('network_'):
        return CONTEXT_FIELDS[AUTO_SOURCES[label.removeprefix('network_')][2]]
    if label.startswith('local_bgp_'):
        return ('prefix', 'origins')
    if label == 'local_threatfox':
        return ('record_count', *IOC_FIELDS['threatfox'], 'reference_domains')
    if label == 'local_urlhaus':
        return ('record_count', *IOC_FIELDS['urlhaus'])
    return ('matched_prefixes', *FEED_FIELDS.get(AUTO_SOURCES[label.removeprefix('feed_')][2], ()))


SUGGESTIONS = ('BLOCK_CANDIDATE', 'REVIEW', 'DO_NOT_BLOCK', 'NO_EVIDENCE', 'NOT_ASSESSED')


def classify_aof(row):
    """Combine every AOF source into one class, the tools named and the latest date.

    REPORTED_IN_ATTACK: named in a published attack report.
    CONSOLE_SEEN: a framework console is currently seen on the address.
    CONSOLE_PAST: one was seen or reported before; the tenant may have changed.
    """
    tools, dates, found = set(), set(), set()
    for name, kind, tool in (
        ('feed_aof_reported', 'REPORTED_IN_ATTACK', ''),
        ('network_aof_exposure', 'CONSOLE_SEEN', ''),
        ('network_aof_shodan_artex', 'CONSOLE_SEEN', 'artex'),
        ('network_aof_shodan_cairn', 'CONSOLE_SEEN', 'cairn'),
        ('network_aof_shodan_cyberstrikeai', 'CONSOLE_SEEN', 'cyberstrikeai'),
        ('network_aof_history', 'CONSOLE_PAST', 'artex'),
    ):
        if row.get(name + '_status') != 'MATCH':
            continue
        found.add(kind)
        named = tool or row.get(f'{name}_framework') or row.get(f'{name}_tools') or ''
        tools |= {x.strip().lower() for x in named.split('|')} - {''}
        for field in ('last_seen', 'reported', 'first_reported'):
            dates |= set(row.get(f'{name}_{field}', '').split('|')) - {''}
    return next((k for k in AOF_CLASSES if k in found), ''), '|'.join(sorted(tools)), max(dates, default='')


def rate_iocs(kind, records, fetched_utc, max_age_days):
    """Rate the ThreatFox or URLhaus records matched by one address.

    ThreatFox exports its whole history, so a hit may describe a server that was
    cleaned up years ago. Age is counted back from retrieval, so replays agree.

    Returns:
        'confirmed': a recent record with high confidence or a URL still online.
        'weak': recent, but low confidence or offline.
        'stale': no record with a date inside the limit.
    """
    fetched = datetime.fromisoformat(fetched_utc)
    rating = 'stale'
    for record in records:
        for field in ('last_seen_utc', 'first_seen_utc', 'last_online', 'dateadded'):
            try:
                seen = datetime.fromisoformat(record.get(field, '').strip()).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if fetched - seen <= timedelta(days=max_age_days):
                if kind == 'threatfox':
                    level = record['confidence_level']
                    confirmed = level.isdigit() and int(level) >= THREATFOX_CONFIRMED
                else:
                    confirmed = record['url_status'] == 'online'
                if confirmed:
                    return 'confirmed'
                rating = 'weak'
    return rating


def suggest_block(row, labels, stale, confirmed, protected, unchecked, min_providers, min_ipsum, local=()):
    """Turn one row's datapoints into an explained blocking suggestion.

    Inbound and outbound are judged separately: one report of an attack plus one
    report of a malware server are not two opinions about the same traffic.

    Args:
        row: Enriched output row.
        labels: Matched threat-evidence labels.
        stale: Subset of labels whose evidence is too old to act on.
        confirmed: Subset of malware-server labels strong enough by themselves.
        protected: Names of user never-block lists containing the address.
        unchecked: Guard sources that were not available for this address.
        min_providers: Distinct publishers, IPsum excluded, that suffice.
        min_ipsum: IPsum list count that suffices by itself.
        local: Labels of the user's own --feed and --report files.

    Returns:
        Tuple (suggestion, reason codes, directions). Every rule that applied is
        named in the reasons. Protection always wins over evidence.
    """
    reasons = []
    ip = iplib.ip_address(row['ip'])
    # Python calls multicast and some reserved ranges global.
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        reasons.append('NON_GLOBAL_ADDRESS')
    reasons += [f'NEVER_BLOCK_LIST:{name}' for name in protected]
    services = set(row.get('network_aws_ranges_service', '').split('|'))
    if (
        services & AWS_SHARED_SERVICES
        or any(row.get(f'network_cloudflare{v}_status') == 'MATCH' for v in (4, 6))
        or 'cdn' in row.get('network_aof_exposure_network', '').split('|')
    ):
        reasons.append('SHARED_CDN')
    if row.get('network_googlebot_status') == 'MATCH':
        reasons.append('SEARCH_CRAWLER')
    protected_address = bool(reasons)

    fresh = set(labels) - set(stale)
    by_direction = {
        d: {x for x in fresh if d in DIRECTIONS.get(x, BOTH_DIRECTIONS)} for d in (INBOUND, OUTBOUND)
    }
    strong = {
        d for d, found in by_direction.items() if provider_count(found - {'feed_ipsum'}) >= min_providers
    }
    if fresh & {'feed_spamhaus4', 'feed_spamhaus6'}:
        reasons.append('SPAMHAUS_DROP')
        strong = {INBOUND, OUTBOUND}
    providers = provider_count(by_direction[INBOUND] - {'feed_ipsum'} - set(local))
    if providers:
        reasons.append(f'PROVIDERS:{providers}')
    # Your own evidence counts like a publisher but is named, so nobody mistakes it for public data.
    reasons += [f'LOCAL_REPORT:{x.split("_", 1)[1]}' for x in sorted(fresh & set(local))]
    ipsum = int(row.get('feed_ipsum_list_count') or 0) if 'feed_ipsum' in fresh else 0
    if ipsum:
        reasons.append(f'IPSUM_LISTS:{ipsum}')
        if ipsum >= min_ipsum:
            strong.add(INBOUND)
    for label in sorted(fresh):
        if DIRECTIONS.get(label) == (OUTBOUND,):
            name = label.split('_', 1)[1]
            reasons.append(f'MALWARE_SERVER:{name}' if label in confirmed else f'MALWARE_SERVER_WEAK:{name}')
            if label in confirmed:
                strong.add(OUTBOUND)
    if stale:
        reasons.append('STALE_EVIDENCE')
    context = False
    if row['aof_class']:
        reasons.append(AOF_CLASSES[row['aof_class']])
        context = True
    if row.get('network_tor_exit_status') == 'MATCH':
        reasons.append('TOR_EXIT')
        context = True

    if protected_address:
        suggestion = 'DO_NOT_BLOCK'
    elif strong and unchecked:
        reasons += [f'GUARD_NOT_CHECKED:{name}' for name in unchecked]
        suggestion = 'REVIEW'
    elif strong:
        suggestion = 'BLOCK_CANDIDATE'
    elif labels or context:
        suggestion = 'REVIEW'
    elif row['public_evidence_status'] == 'NOT_ASSESSED':
        suggestion = 'NOT_ASSESSED'
    else:
        suggestion = 'NO_EVIDENCE'
    directions = strong or {d for d, found in by_direction.items() if found}
    return suggestion, reasons, sorted(directions)


def write_blocklist(path, rows, fmt, direction, header):
    """Write the BLOCK_CANDIDATE addresses for one traffic direction.

    Only single addresses from the input are written; ranges are never widened.
    plain is one address per line with a comment header. aws-waf is one IP set
    body per family, since an AWS WAF IP set holds a single family.

    Returns:
        Tuple (address count, SHA-256 of the file).
    """
    chosen = [
        r for r in rows if r['block_suggestion'] == 'BLOCK_CANDIDATE' and direction in r['block_direction']
    ]
    with path.open('w', encoding='utf-8', newline='') as f:
        if fmt == 'aws-waf':
            json.dump(
                {
                    f'IPV{v}': {
                        'IPAddressVersion': f'IPV{v}',
                        'Addresses': [
                            f'{r["ip"]}/{32 if v == 4 else 128}' for r in chosen if r['ip_version'] == v
                        ],
                    }
                    for v in (4, 6)
                },
                f,
                indent=2,
            )
        else:
            f.writelines(f'# {line}\n' for line in header)
            f.writelines(r['ip'] + '\n' for r in chosen)
    return len(chosen), sha(path)


def main():
    """Parse CLI arguments, validate option combinations and run enrichment.

    The required argument is an IP list path or "-" for standard input.
    Configure source acquisition, cache/replay policy, output format and
    optional local datasets; spool stdin to a temporary file if necessary.
    """
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--version', action='version', version=VERSION)
    p.add_argument('input', nargs='+', help='IP list file (TXT/CSV), one or more addresses, or - for stdin')
    p.add_argument(
        '-o',
        '--output',
        type=Path,
        help='Output file, or - for stdout (default: INPUT.enriched.csv; terminal for addresses and tables)',
    )
    p.add_argument(
        '--output-format',
        choices=('csv', 'jsonl', 'table'),
        help='Default: csv for a file, table for addresses',
    )
    p.add_argument(
        '--only',
        action='append',
        choices=SUGGESTIONS,
        help='Write only rows with this suggestion; repeatable',
    )
    p.add_argument(
        '--columns',
        help='Comma-separated columns to write; wildcards allowed, e.g. "block_*,local_threatfox_*"',
    )
    p.add_argument('-v', '--verbose', action='store_true', help='Show the cache status of every source')
    p.add_argument(
        '--engine',
        choices=('sqlite', 'scan'),
        default='sqlite',
        help='Persistent indexes (default), or a streaming scan that stores no index',
    )
    p.add_argument(
        '--rebuild-index',
        action='store_true',
        help='Regenerate derived indexes from selected verified source snapshots',
    )
    p.add_argument(
        '--stable-output',
        action='store_true',
        help='Leave runtime timestamp blank in rows; retain it in manifest',
    )
    p.add_argument(
        '--feed',
        action='append',
        type=pair,
        default=[],
        help='Local reputation/behavioral IP or CIDR list, NAME=PATH; repeatable',
    )
    p.add_argument(
        '--feed-format',
        action='append',
        type=feed_format,
        default=[],
        help='Parser for a manual --feed: NAME=FORMAT',
    )
    p.add_argument(
        '--report',
        action='append',
        type=pair,
        default=[],
        help='Local report IOC IP/CIDR list, NAME=PATH; repeatable',
    )
    p.add_argument(
        '--bgp',
        action='append',
        type=pair,
        default=[],
        help='Local CAIDA pfx2as snapshot, LABEL=PATH; repeatable',
    )
    p.add_argument(
        '--attributes',
        action='append',
        type=pair,
        default=[],
        help='Preprocessed per-IP CSV e.g. RPKI/RIR/RIS, LABEL=PATH; repeatable',
    )
    p.add_argument(
        '--never-block',
        action='append',
        type=pair,
        default=[],
        help='Local IP/CIDR list that must never be suggested for blocking, NAME=PATH; repeatable',
    )
    p.add_argument('--blocklist', type=Path, help='Also write BLOCK_CANDIDATE addresses to this file')
    p.add_argument('--blocklist-format', choices=('plain', 'aws-waf'), default='plain')
    p.add_argument(
        '--blocklist-direction',
        choices=('inbound', 'outbound'),
        default='inbound',
        help='inbound: addresses reported attacking (WAF, edge); outbound: malware servers (proxy, egress)',
    )
    p.add_argument(
        '--blocklist-ttl-days', type=positive_int, default=7, help='Expiry written in the plain header (7)'
    )
    p.add_argument(
        '--block-min-providers',
        type=positive_int,
        default=2,
        help='Distinct publishers, excluding IPsum, that make a candidate (default 2)',
    )
    p.add_argument(
        '--block-min-ipsum', type=positive_int, default=3, help='IPsum list count that makes a candidate (3)'
    )
    p.add_argument(
        '--block-max-ioc-age-days',
        type=positive_int,
        default=30,
        help='Older ThreatFox/URLhaus records do not support blocking (default 30)',
    )
    p.add_argument(
        '--allow-unchecked-guards',
        action='store_true',
        help='Allow candidates when CDN/crawler ranges were not checked; risks blocking shared services',
    )
    p.add_argument('--threatfox', type=Path, help='Local raw 15-column full CSV or CSV ZIP')
    p.add_argument('--urlhaus', type=Path, help='Local raw 9-column recent CSV or CSV ZIP')
    p.add_argument(
        '--manifest',
        type=Path,
        help='JSON audit manifest (default adjacent to output; stdout requires explicit path)',
    )
    p.add_argument(
        '--no-auto', dest='auto', action='store_false', help='Use only explicitly supplied local feeds'
    )
    p.add_argument(
        '--auto-source',
        action='append',
        choices=AUTO_NAMES,
        help='Select a subset of automatic sources (repeatable)',
    )
    p.add_argument(
        '--cache-dir',
        type=Path,
        default=Path(os.environ.get('XDG_CACHE_HOME', str(Path.home() / '.cache'))) / 'cti-enrich',
        help='Dataset cache directory (default ~/.cache/cti-enrich or XDG_CACHE_HOME)',
    )
    p.add_argument(
        '--replay-manifest',
        type=Path,
        help='Use exact automatic snapshot digests from a past manifest; offline only',
    )
    p.add_argument('--refresh', action='store_true', help='Fetch new snapshots instead of reusing the cache')
    p.add_argument('--offline', action='store_true', help='Require cached datasets; never access network')
    p.add_argument(
        '--max-age-hours',
        type=nonnegative_hours,
        default=24.0,
        help='Maximum automatic cache age before refreshing (default 24h)',
    )
    p.add_argument(
        '--source-max-age',
        action='append',
        type=source_age,
        default=[],
        help='Override freshness policy for an automatic source: NAME=HOURS',
    )
    p.add_argument(
        '--max-publisher-age-hours',
        type=nonnegative_hours,
        default=168.0,
        help='Flag sources whose own update date was older than this when fetched (default 168h); reported, never excluded',
    )
    p.add_argument(
        '--stale-if-error',
        action='store_true',
        help='Explicitly allow a verified cached snapshot if refresh fails; manifest records fallback',
    )
    p.add_argument(
        '--strict-downloads',
        action='store_true',
        help='Abort if any requested automatic source is unavailable',
    )
    p.add_argument(
        '--bgp-date',
        type=date.fromisoformat,
        help='Optional UTC date for CAIDA snapshot (nearest available day on or before date)',
    )
    args = p.parse_args()
    global VERBOSE
    VERBOSE = args.verbose
    args.network_sources = []
    # Before automatic sources are added to args.feed.
    args.local_labels = {'feed_' + n for n, _ in args.feed} | {'report_' + n for n, _ in args.report}
    args.columns = [c.strip() for c in args.columns.split(',') if c.strip()] if args.columns else None
    addresses = None
    if len(args.input) > 1 or is_address(args.input[0]):
        wrong = [x for x in args.input if not is_address(x)]
        if wrong:
            p.error(f'Give one file or only IP addresses; not an address: {wrong[0]}')
        addresses = '\n'.join(args.input)
    args.input = Path('-') if addresses else Path(args.input[0])
    args.output_format = args.output_format or ('table' if addresses and args.output is None else 'csv')
    if args.output is None and args.output_format == 'table':
        args.output = Path('-')
    if args.rebuild_index and args.engine != 'sqlite':
        p.error('--rebuild-index requires the sqlite engine')
    if (args.refresh or args.auto_source or args.strict_downloads or args.bgp_date) and not args.auto:
        p.error('Automatic acquisition options conflict with --no-auto')
    if args.refresh and args.offline:
        p.error('--refresh conflicts with --offline')
    args.replay_data = None
    if args.replay_manifest:
        if not (args.auto and args.offline):
            p.error('--replay-manifest requires --offline and conflicts with --no-auto')
        if args.bgp_date or args.refresh or args.stale_if_error:
            p.error('Replay conflicts with BGP date, refresh and fallback options')
        args.replay_data = json.loads(args.replay_manifest.read_text(encoding='utf-8'))
        if not isinstance(args.replay_data, dict) or not isinstance(args.replay_data.get('sources'), dict):
            p.error('Invalid replay manifest')
    if args.blocklist and args.replay_manifest:
        p.error(
            '--blocklist conflicts with --replay-manifest: a past snapshot must not drive a current block'
        )
    if args.blocklist == Path('-'):
        p.error('--blocklist needs a file path')
    args.source_max_ages = dict(args.source_max_age)
    args.manual_formats = dict(args.feed_format)
    if set(args.manual_formats) - {name for name, _ in args.feed}:
        p.error('--feed-format must refer to a supplied --feed')
    if not args.auto and (args.source_max_age or args.stale_if_error):
        p.error('Cache age overrides and fallback conflict with --no-auto')
    if args.output is None:
        stem = args.input.stem if args.input != Path('-') else 'stdin'
        args.output = args.input.with_name(stem + '.enriched.' + args.output_format)
    if not args.manifest and args.output != Path('-'):
        args.manifest = args.output.with_suffix('.manifest.json')
    if args.input == Path('-'):
        with tempfile.TemporaryDirectory(prefix='cti-input-') as td:
            args.input = Path(td) / 'stdin.txt'
            args.input.write_text(addresses or sys.stdin.read(), encoding='utf-8')
            run(args, p)
    else:
        run(args, p)


def run(args, p):
    """Execute one complete enrichment and produce result and audit outputs.

    Args:
        args: Validated CLI configuration.
        p: ArgumentParser used to report path/option conflicts.

    Load and deduplicate inputs, resolve sources, correlate local datasets,
    separate network context from threat evidence, order result rows, and
    write the selected output format plus optional JSON manifest. Report
    source coverage and unavailable datasets without interpreting absence
    as safety or assigning incident attribution.
    """
    ips, input_stats = load_input(args.input)
    for destination in (args.output, args.manifest, args.blocklist):
        if (
            destination is not None
            and destination != Path('-')
            and destination.exists()
            and not stat.S_ISREG(destination.stat().st_mode)
        ):
            p.error(
                'Output, manifest and blocklist must be regular files; use -o - with shell redirection for device files'
            )
    if (args.auto or args.engine == 'sqlite') and any(
        x is not None and x.resolve().is_relative_to(args.cache_dir.resolve())
        for x in (args.output, args.manifest, args.blocklist)
        if x != Path('-')
    ):
        p.error('Output, manifest and blocklist must be outside the dataset cache')
    paths = [args.input, args.threatfox, args.urlhaus, args.replay_manifest] + [
        x[1] for x in args.feed + args.report + args.bgp + args.attributes + args.never_block
    ]
    paths = [x.resolve() for x in paths if x is not None]
    if args.output.resolve() in paths or (
        args.manifest
        and (args.manifest.resolve() in paths or args.manifest.resolve() == args.output.resolve())
    ):
        p.error('Output/manifest must not overwrite input files')
    if args.blocklist and args.blocklist.resolve() in paths + [
        x.resolve() for x in (args.output, args.manifest) if x is not None
    ]:
        p.error('Blocklist must not overwrite another input or output')
    auto_meta, unavailable, formats = acquire_auto(args) if args.auto else ({}, {}, {})
    formats.update(args.manual_formats)
    targets = set(ips)
    store = SnapshotIndex(args.cache_dir, args.rebuild_index) if args.engine == 'sqlite' else None

    def source_digest(label, path):
        """Reuse verified automatic digests or hash a manual local snapshot."""
        return auto_meta.get(label, {}).get('sha256') or sha(path)

    def correlate(label, path, fmt, scan):
        """Dispatch to a persistent index or the streaming scan."""
        digest = source_digest(label, path)
        result = store.match(path, fmt, digest, ips) if store is not None else scan()
        return digest, result

    manifest = {
        'version': VERSION,
        'schema_version': '3.1',
        'python_version': sys.version.split()[0],
        'processed_utc': utc(),
        'sources': {},
        'limitations': [
            'Only fixed publisher bulk downloads when enabled; no per-target requests or active probing.',
            'Source match is not proof of malicious behavior.',
            'Source overlap is not source independence.',
            'Network ownership and routing context are not threat evidence.',
            'No source match is not evidence of safety.',
        ],
    }
    manifest['unavailable_sources'] = unavailable

    def meta(name, path, digest=None, **kw):
        """Register a source digest and metadata, rejecting duplicate labels.

        Reuse the verified automatic-source digest when possible; otherwise
        hash the local file. Return the registered SHA-256 digest.
        """
        if name in manifest['sources']:
            raise ValueError(f'Duplicate source label: {name}')
        h = digest or source_digest(name, path)
        manifest['sources'][name] = {**auto_meta.get(name, {}), 'file': Path(path).name, 'sha256': h, **kw}
        return h

    manifest['settings'] = {
        'offline': args.offline or not args.auto,
        'auto': args.auto,
        'refresh': args.refresh,
        'max_age_hours': args.max_age_hours,
        'source_max_ages': args.source_max_ages,
        'max_publisher_age_hours': args.max_publisher_age_hours,
        'stale_if_error': args.stale_if_error,
        'output_format': args.output_format,
        'only': args.only,
        'columns': args.columns,
        'stable_output': args.stable_output,
        'manual_formats': args.manual_formats,
        'engine': args.engine,
        'block_policy': {
            'min_providers': args.block_min_providers,
            'min_ipsum': args.block_min_ipsum,
            'max_ioc_age_days': args.block_max_ioc_age_days,
            'allow_unchecked_guards': args.allow_unchecked_guards,
        },
        'index_revision': INDEX_REVISION if store is not None else None,
    }
    meta('input', args.input)
    if args.replay_manifest:
        meta('replay_manifest', args.replay_manifest)
    rows = {}
    for ip in ips:
        a = iplib.ip_address(ip)
        rows[ip] = {
            'ip': ip,
            'ip_version': a.version,
            'is_global': a.is_global,
            'is_private': a.is_private,
            'is_loopback': a.is_loopback,
            'is_link_local': a.is_link_local,
            'is_multicast': a.is_multicast,
        }

    def apply_csv(path, label):
        """Join an optional per-IP attribute CSV under a namespaced label.

        Require unique canonical IPs and stable headers. Missing target rows
        are explicitly marked NOT_COVERED. These attributes are context and
        are not counted as reputation or threat matches.
        """
        seen = set()
        records = {}
        headers = None
        for ip, r, k, fields in read_ip_csv(path):
            if ip in seen:
                raise ValueError(f'{path}: duplicate IP {ip}')
            seen.add(ip)
            if headers is None:
                headers = [x for x in fields if x != k]
            if ip in targets:
                records[ip] = r
        if headers is None:
            raise ValueError(f'{path}: empty attribute file')
        meta(label, path, records=len(seen), matched=len(records), kind='context')
        for ip, row in rows.items():
            match = records.get(ip)
            row[f'{label}_coverage'] = 'ROW_PRESENT' if match is not None else 'NOT_COVERED'
            for col in headers:
                dest = f'{label}_{col}'
                if dest in row:
                    raise ValueError(f'Column collision: {dest}')
                row[dest] = match[col] if match is not None else ''

    for name, path in args.attributes:
        apply_csv(path, 'attr_' + name)
    index = PrefixIndex(ips)
    for name, path, fmt in args.network_sources:
        label = 'network_' + name
        digest, (found, n) = correlate(label, path, fmt, lambda: context_matches(path, index, fmt))
        meta(label, path, digest=digest, records=n, matched=len(found), kind='context', format=fmt)
        fields = CONTEXT_FIELDS[fmt]
        for ip, row in rows.items():
            match = found.get(ip, {})
            row[label + '_status'] = 'MATCH' if match else 'NO_MATCH_IN_SNAPSHOT'
            for field in fields:
                row[label + '_' + field] = pack(match.get(field, ()))
    protected = defaultdict(list)
    for name, path in args.never_block:
        found, n, _ = list_matches(path, index)
        meta('never_block_' + name, path, records=n, matched=len(found), kind='policy')
        for ip in found:
            protected[ip].append(name)
    newmatches = defaultdict(set)
    stale = defaultdict(set)
    confirmed = defaultdict(set)
    for prefix, sources in [('feed_', args.feed), ('report_', args.report)]:
        for name, path in sources:
            label = prefix + name
            fmt = formats.get(name, 'plain') if prefix == 'feed_' else 'plain'
            digest, (found, n, details) = correlate(label, path, fmt, lambda: list_matches(path, index, fmt))
            meta(
                label, path, digest=digest, records=n, matched=len(found), kind=prefix.rstrip('_'), format=fmt
            )
            for ip, row in rows.items():
                row[label + '_status'] = 'MATCH' if ip in found else 'NO_MATCH_IN_SNAPSHOT'
                row[label + '_matched_prefixes'] = pack(found.get(ip, ()))
                if fmt == 'ipsum':
                    row[label + '_list_count'] = (
                        max((int(v) for v in details[ip].get('list_count', ())), default='')
                        if ip in found
                        else ''
                    )
                else:
                    for field in FEED_FIELDS.get(fmt, ()):
                        row[label + '_' + field] = pack(details[ip].get(field, ())) if ip in found else ''
                if ip in found:
                    newmatches[ip].add(label)
    for name, path in args.bgp:
        label = 'local_bgp_' + name
        digest, (found, n) = correlate(label, path, 'bgp', lambda: bgp_matches(path, index))
        meta(label, path, digest=digest, records=n, matched=len(found), kind='context')
        for ip, row in rows.items():
            match = found.get(ip)
            row[label + '_status'] = 'OBSERVED' if match else 'NOT_OBSERVED_IN_SNAPSHOT'
            row[label + '_prefix'] = str(match[0]) if match else ''
            row[label + '_origins'] = pack(match[1]) if match else ''
    for kind, path in [('threatfox', args.threatfox), ('urlhaus', args.urlhaus)]:
        if not path:
            continue
        label = 'local_' + kind
        digest, (found, n) = correlate(label, path, kind, lambda: abuse_matches(path, targets, kind))
        meta(
            label,
            path,
            digest=digest,
            records=n,
            matched=len(found),
            match_scope='IP literal only; no DNS or access to listed services',
        )
        for ip, row in rows.items():
            rec = found.get(ip, [])
            row[label + '_status'] = 'MATCH' if rec else 'NO_MATCH_IN_SNAPSHOT'
            row[label + '_record_count'] = len(rec)
            for field in IOC_FIELDS[kind]:
                row[label + '_' + field] = pack(r[field] for r in rec)
            if kind == 'threatfox':
                row[label + '_reference_domains'] = pack(domain(r['reference']) for r in rec)
            if rec:
                newmatches[ip].add(label)
                fetched = auto_meta.get(label, {}).get('fetched_utc') or manifest['processed_utc']
                rating = rate_iocs(kind, rec, fetched, args.block_max_ioc_age_days)
                if rating == 'stale':
                    stale[ip].add(label)
                elif rating == 'confirmed':
                    confirmed[ip].add(label)
    available_threat_sources = len(args.feed) + len(args.report) + bool(args.threatfox) + bool(args.urlhaus)
    unavailable_threat_sources = sum(
        not label.startswith(('local_bgp_', 'network_')) for label in unavailable
    )
    local_coverage = (
        'PARTIAL'
        if available_threat_sources and unavailable_threat_sources
        else 'ASSESSED'
        if available_threat_sources
        else 'UNAVAILABLE'
        if unavailable_threat_sources
        else 'NOT_REQUESTED'
    )
    # Stable core schema, including fields for unavailable automatic sources.
    for ip, row in rows.items():
        for label in unavailable:
            row[label + '_status'] = 'UNAVAILABLE'
            for field in auto_fields(label):
                row.setdefault(label + '_' + field, '')
        for label, family in SOURCE_FAMILY.items():
            # A hit always stands: a manual file may reuse one of these names.
            if row['ip_version'] != family and row.get(label + '_status') not in (None, 'MATCH', 'OBSERVED'):
                row[label + '_status'] = 'NOT_APPLICABLE'
        row['matched_sources'] = pack(newmatches[ip])
        row['matched_source_count'] = len(newmatches[ip])
        row['matched_provider_count'] = provider_count(newmatches[ip])
        row['threat_source_coverage'] = local_coverage
        row['public_evidence_status'] = (
            'MATCH_REPORTED'
            if newmatches[ip]
            else 'NO_MATCH_IN_ASSESSED_SOURCES'
            if available_threat_sources
            else 'NOT_ASSESSED'
        )
        stale[ip] |= {x for x in newmatches[ip] if auto_meta.get(x, {}).get('evidence_stale')}
        row['aof_class'], row['aof_tools'], row['aof_last_seen'] = classify_aof(row)
        review_by = row.get('feed_aof_reported_review_by', '')
        fetched = auto_meta.get('feed_aof_reported', {}).get('fetched_utc') or manifest['processed_utc']
        if review_by and max(review_by.split('|')) < fetched[:10]:
            stale[ip].add('feed_aof_reported')
        if 'feed_feodo' in newmatches[ip]:  # Feodo lists only verified botnet controllers.
            confirmed[ip].add('feed_feodo')
        unchecked = [
            name
            for name in GUARDS[row['ip_version']]
            if row.get(f'network_{name}_status') not in ('MATCH', 'NO_MATCH_IN_SNAPSHOT')
        ]
        suggestion, reasons, directions = suggest_block(
            row,
            newmatches[ip],
            stale[ip],
            confirmed[ip],
            protected[ip],
            [] if args.allow_unchecked_guards else unchecked,
            args.block_min_providers,
            args.block_min_ipsum,
            args.local_labels,
        )
        row['block_suggestion'] = suggestion
        row['block_reasons'] = '|'.join(reasons)
        row['block_direction'] = '|'.join(directions)
        row['processed_utc'] = '' if args.stable_output else manifest['processed_utc']
    first = (
        'ip',
        'ip_version',
        'is_global',
        'is_private',
        'is_loopback',
        'is_link_local',
        'is_multicast',
        'public_evidence_status',
        'threat_source_coverage',
        'matched_source_count',
        'matched_provider_count',
        'matched_sources',
        'block_suggestion',
        'block_reasons',
        'block_direction',
        'aof_class',
        'aof_tools',
        'aof_last_seen',
    )
    columns = list(first) + sorted(set(next(iter(rows.values()))) - set(first))
    sorted_rows = [
        {k: r[k] for k in columns}
        for r in sorted(
            rows.values(), key=lambda r: (iplib.ip_address(r['ip']).version, int(iplib.ip_address(r['ip'])))
        )
    ]
    written = [r for r in sorted_rows if not args.only or r['block_suggestion'] in args.only]
    if args.columns:
        columns = select_columns(args.columns, columns)
    elif args.output_format == 'table':
        any_aof = any(r['aof_class'] for r in written)
        columns = [c for c in TABLE_COLUMNS if c in columns and (any_aof or c != 'aof_tools')]
    detailed = len(sorted_rows) == 1 and not args.columns
    source_summary = {}
    for label, record in manifest['sources'].items():
        if 'matched' in record:
            source_summary[label] = {
                'status': 'ASSESSED',
                'matched_ips': record['matched'],
                'kind': record.get('kind', 'ioc'),
                'matched_ip_share_pct': round(100 * record['matched'] / len(ips), 6),
            }
    for label in unavailable:
        source_summary[label] = {'status': 'UNAVAILABLE'}
    manifest['source_summary'] = source_summary
    if store is not None:
        manifest['derived_indexes'] = {f'{fmt}:{digest}': info for (fmt, digest), info in store.used.items()}
    manifest['evidence_groups'] = dict(Counter(row['public_evidence_status'] for row in rows.values()))
    networks = defaultdict(Counter)
    for row in rows.values():
        asn = row.get('network_ip2asn_asn')
        if asn:
            key_ = (asn, row['network_ip2asn_as_description'])
            networks[key_].update(ips=1, block_candidates=row['block_suggestion'] == 'BLOCK_CANDIDATE')
    manifest['networks'] = [
        {'asn': asn, 'as_description': name, **counts}
        for (asn, name), counts in sorted(networks.items(), key=lambda x: (-x[1]['ips'], x[0]))[:25]
    ]
    manifest['limitations'].extend(
        [
            'Cache freshness is time since retrieval, not necessarily time since publisher observation.',
            'Block suggestions apply fixed rules to public data; they do not know your users, partners or traffic.',
            'An AOF console seen on an address does not mean it attacked anyone.',
            'An IP list alone cannot establish actual traffic, operator identity, exploit success, or campaign attribution.',
            'Feed/report source counts are not an independent-source confidence score.',
            'JSONL preserves raw feed strings; CSV escapes spreadsheet formula-like strings.',
        ]
    )
    if args.output == Path('-'):
        with tempfile.TemporaryDirectory(prefix='cti-output-') as td:
            temp = Path(td) / ('output.' + args.output_format)
            output_hash = write_output(temp, written, columns, args.output_format, detailed)
            with temp.open('rb') as f:
                shutil.copyfileobj(f, sys.stdout.buffer)
            sys.stdout.buffer.flush()
    else:
        with atomic_destination(args.output) as temp:
            output_hash = write_output(temp, written, columns, args.output_format, detailed)
    blocklist = None
    if args.blocklist:
        now = datetime.now(timezone.utc)
        header = [
            f'CTI Enrich {VERSION} blocklist, direction: {args.blocklist_direction}',
            'Review before use. Matches are reports, not proof. Regenerate instead of extending.',
        ]
        if not args.stable_output:
            expires = now + timedelta(days=args.blocklist_ttl_days)
            header.append(
                f'generated_utc: {now:%Y-%m-%dT%H:%M:%SZ}  expires_utc: {expires:%Y-%m-%dT%H:%M:%SZ}'
            )
        with atomic_destination(args.blocklist) as temp:
            count, digest = write_blocklist(
                temp, sorted_rows, args.blocklist_format, args.blocklist_direction.upper(), header
            )
        blocklist = {
            'file': args.blocklist.name,
            'format': args.blocklist_format,
            'direction': args.blocklist_direction,
            'addresses': count,
            'sha256': digest,
        }
    manifest['blocklist'] = blocklist
    manifest['summary'] = {
        **input_stats,
        'block_suggestion': dict(Counter(r['block_suggestion'] for r in rows.values())),
        'aof_class': dict(Counter(r['aof_class'] for r in rows.values() if r['aof_class'])),
        'unique_ips': len(rows),
        'public_evidence_status': dict(Counter(r['public_evidence_status'] for r in rows.values())),
        'threat_source_coverage': local_coverage,
        'available_threat_sources': available_threat_sources,
        'unavailable_threat_sources': unavailable_threat_sources,
        'publisher_stale_sources': sorted(
            k for k, v in auto_meta.items() if v['publisher_freshness'] == 'STALE'
        ),
        'output_sha256': output_hash,
        'output_rows': len(written),
        'output_columns': len(columns),
        'unavailable_sources': len(unavailable),
    }
    if args.manifest:
        with atomic_destination(args.manifest) as tmp:
            tmp.write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    files = [('Output', args.output), ('Blocklist', args.blocklist), ('Manifest', args.manifest)]
    # stdout carries only results, so it stays safe to pipe.
    print('\n'.join(summary_lines(manifest, files)), file=sys.stderr)


if __name__ == '__main__':
    try:
        main()
    except BrokenPipeError:
        # The reader closed early, e.g. "| head". Silence the flush at exit too.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except (ValueError, OSError, csv.Error, zipfile.BadZipFile, EOFError, sqlite3.Error) as exc:
        sys.exit(f'ERROR: {exc}')
