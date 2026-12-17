#!/usr/bin/env python3
# Copyright 2026 Daniel Biazus
# SPDX-License-Identifier: Apache-2.0
"""Generic defensive IP intelligence enrichment. Python 3.10+, standard library only.
Only required input: a list of IPv4/IPv6 addresses (TXT or CSV).
Downloads publisher bulk snapshots by default, never sends target IPs to third parties.
Persistent SQLite snapshot indexes are the default; --engine scan retains streaming mode.
Optional ABUSECH_AUTH_KEY enables authenticated feeds; missing sources stay explicit.
Review each publisher's terms before professional use or redistribution.
"""

import argparse
import csv
import gzip
import hashlib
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

VERSION = '4.0.0'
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
    'threatfox': ('https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip', 'zip', 'threatfox'),
    'urlhaus': ('https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv', 'csv', 'urlhaus'),
}
# Network sources are context, not threat indicators.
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
SOURCE_FAMILY = {'feed_spamhaus4': 4, 'feed_spamhaus6': 6, 'local_bgp_bgp4': 4, 'local_bgp_bgp6': 6}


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


def stream_download(url, path, limit=256 * 1024 * 1024):
    """Stream one HTTPS publisher resource into a local file.

    Args:
        url: Publisher resource URL.
        path: Destination Path, overwritten if already present.
        limit: Maximum downloaded byte count (default 256 MiB).

    Returns:
        Actual number of bytes written.

    Raises:
        ValueError: Insecure URL, oversized, empty or incomplete response.
        OSError: Transport or local I/O failure.

    Uses a 90-second socket timeout and writes periodic progress to stderr.
    """
    if urlsplit(url).scheme != 'https':
        raise ValueError('HTTPS required')
    req = urllib.request.Request(
        url, headers={'User-Agent': f'CTI-Enrichment/{VERSION}', 'Accept-Encoding': 'identity'}
    )
    size = 0
    started = last = time.monotonic()
    with OPENER.open(req, timeout=90) as response, path.open('wb') as f:
        length = int(response.headers.get('Content-Length') or 0)
        if length > limit:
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
                print(
                    f'  {size / 1e6:.1f} MB | {size * 8 / max(now - started, 1) / 1e6:.2f} Mbps',
                    file=sys.stderr,
                    flush=True,
                )
                last = now
        if not size or (length and size != length):
            raise ValueError('Empty or incomplete download')
    return size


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
    if fmt in ('ip2asn', 'aws_ranges'):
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
            if fmt == 'spamhaus':
                for line in f:
                    if '"timestamp"' in line:
                        return datetime.fromtimestamp(json.loads(line)['timestamp'], timezone.utc)
                return None
            if fmt not in ('plain', 'ipsum', 'dshield', 'threatfox', 'urlhaus'):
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
    """Yield (start, end, attributes) for IPtoASN or AWS prefix records.

    Bounds are inclusive ipaddress objects of the same address family. AWS
    records preserve overlapping service ranges and all original attributes
    present. Invalid ranges fail rather than generating negative evidence.
    """
    with text(path) as f:
        if fmt == 'ip2asn':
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
    elif fmt in ('ip2asn', 'aws_ranges'):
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
            print(f'[index:{fmt}] BUILD {digest[:12]}', file=sys.stderr, flush=True)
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
            print(f'[index:{fmt}] {status} | {info["records"]} records', file=sys.stderr, flush=True)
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
        elif fmt in ('ip2asn', 'aws_ranges'):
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
                    elif fmt in ('ip2asn', 'aws_ranges'):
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
        if fmt in ('bgp', 'ip2asn', 'aws_ranges', 'threatfox', 'urlhaus'):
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
        with tempfile.TemporaryDirectory(dir=self.root, prefix='.partial-') as td:
            path = Path(td) / ('dataset.' + ext)
            try:
                size = stream_download(url, path)
                records = validate_download(path, fmt)
            except Exception as exc:
                code = getattr(exc, 'code', None)
                raise ValueError(
                    'Download or validation failed: '
                    + type(exc).__name__
                    + (f' HTTP {code}' if isinstance(code, int) else '')
                ) from None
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
        if name in ('ip2asn', 'aws_ranges')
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
        print(f'[{name}] checking cache', file=sys.stderr, flush=True)
        try:
            if name in ('bgp4', 'bgp6'):
                path, record = cache.acquire(name, '', 'gz', 'bgp', args.bgp_date)
                args.bgp.append((name, path))
            else:
                url, ext, fmt = AUTO_SOURCES[name]
                path, record = cache.acquire(name, url, ext, fmt)
                if name in ('threatfox', 'urlhaus'):
                    setattr(args, name, path)
                elif fmt in ('ip2asn', 'aws_ranges'):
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
            sources[label] = record
            print(f'[{name}] {record["cache_status"]} | {record["freshness"]}', file=sys.stderr, flush=True)
            if record['publisher_freshness'] == 'STALE':
                print(
                    f'[{name}] WARNING: publisher content last updated {record["publisher_updated_utc"]}',
                    file=sys.stderr,
                    flush=True,
                )
        except Exception as exc:
            # Credential-bearing transport errors are sanitized by acquire().
            reason = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
            failures[label] = {'status': 'UNAVAILABLE', 'reason': reason}
            print(f'[{name}] unavailable: {reason}', file=sys.stderr, flush=True)
    if failures and args.strict_downloads:
        raise ValueError('One or more requested sources unavailable; see diagnostics')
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


def write_output(path, records, output_format):
    """Serialize the ordered result rows and hash the written bytes.

    Args:
        path: Destination Path.
        records: Nonempty sequence of consistently keyed dictionaries.
        output_format: csv or jsonl.

    Returns:
        SHA-256 digest of the written output.

    CSV uses UTF-8 with BOM and escapes formula-like values; JSONL uses
    UTF-8 and preserves value types and strings.
    """
    if output_format == 'jsonl':
        with path.open('w', encoding='utf-8', newline='') as f:
            for row in records:
                f.write(json.dumps(row, ensure_ascii=False, separators=(',', ':')) + '\n')
    else:
        with path.open('w', encoding='utf-8-sig', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=list(records[0]))
            writer.writeheader()
            writer.writerows({k: csv_safe(v) for k, v in row.items()} for row in records)
    return sha(path)


IP2ASN_FIELDS = ('range_start', 'range_end', 'asn', 'country_code', 'as_description')
AWS_FIELDS = ('prefix', 'region', 'service', 'network_border_group')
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
    if label == 'network_ip2asn':
        return IP2ASN_FIELDS
    if label == 'network_aws_ranges':
        return AWS_FIELDS
    if label.startswith('local_bgp_'):
        return ('prefix', 'origins')
    if label == 'local_threatfox':
        return ('record_count', *IOC_FIELDS['threatfox'], 'reference_domains')
    if label == 'local_urlhaus':
        return ('record_count', *IOC_FIELDS['urlhaus'])
    if label == 'feed_ipsum':
        return ('matched_prefixes', 'list_count')
    if label in ('feed_spamhaus4', 'feed_spamhaus6'):
        return ('matched_prefixes', 'sbl_id', 'rir')
    return ('matched_prefixes',)


def main():
    """Parse CLI arguments, validate option combinations and run enrichment.

    The required argument is an IP list path or "-" for standard input.
    Configure source acquisition, cache/replay policy, output format and
    optional local datasets; spool stdin to a temporary file if necessary.
    """
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--version', action='version', version=VERSION)
    p.add_argument('input', type=Path, help='TXT/CSV IP list, with or without header; - for stdin')
    p.add_argument(
        '-o', '--output', type=Path, help='Output file (default INPUT.enriched.csv/jsonl), or - for stdout'
    )
    p.add_argument('--output-format', choices=('csv', 'jsonl'), default='csv')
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
    args.network_sources = []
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
            args.input.write_text(sys.stdin.read(), encoding='utf-8')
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
    for destination in (args.output, args.manifest):
        if (
            destination is not None
            and destination != Path('-')
            and destination.exists()
            and not stat.S_ISREG(destination.stat().st_mode)
        ):
            p.error(
                'Output and manifest must be regular files; use -o - with shell redirection for device files'
            )
    if (args.auto or args.engine == 'sqlite') and any(
        x is not None and x.resolve().is_relative_to(args.cache_dir.resolve())
        for x in (args.output, args.manifest)
        if x != Path('-')
    ):
        p.error('Output and manifest must be outside the dataset cache')
    paths = [args.input, args.threatfox, args.urlhaus, args.replay_manifest] + [
        x[1] for x in args.feed + args.report + args.bgp + args.attributes
    ]
    paths = [x.resolve() for x in paths if x is not None]
    if args.output.resolve() in paths or (
        args.manifest
        and (args.manifest.resolve() in paths or args.manifest.resolve() == args.output.resolve())
    ):
        p.error('Output/manifest must not overwrite input files')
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
        'schema_version': '3.0',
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
        'stable_output': args.stable_output,
        'manual_formats': args.manual_formats,
        'engine': args.engine,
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
        fields = IP2ASN_FIELDS if fmt == 'ip2asn' else AWS_FIELDS
        for ip, row in rows.items():
            match = found.get(ip, {})
            row[label + '_status'] = 'MATCH' if match else 'NO_MATCH_IN_SNAPSHOT'
            for field in fields:
                row[label + '_' + field] = pack(match.get(field, ()))
    newmatches = defaultdict(set)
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
                elif fmt == 'spamhaus':
                    for field in ('sbl_id', 'rir'):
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
    )
    columns = list(first) + sorted(set(next(iter(rows.values()))) - set(first))
    sorted_rows = [
        {k: r[k] for k in columns}
        for r in sorted(
            rows.values(), key=lambda r: (iplib.ip_address(r['ip']).version, int(iplib.ip_address(r['ip'])))
        )
    ]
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
    manifest['limitations'].extend(
        [
            'Cache freshness is time since retrieval, not necessarily time since publisher observation.',
            'An IP list alone cannot establish actual traffic, operator identity, exploit success, or campaign attribution.',
            'Feed/report source counts are not an independent-source confidence score.',
            'JSONL preserves raw feed strings; CSV escapes spreadsheet formula-like strings.',
        ]
    )
    if args.output == Path('-'):
        with tempfile.TemporaryDirectory(prefix='cti-output-') as td:
            temp = Path(td) / ('output.' + args.output_format)
            output_hash = write_output(temp, sorted_rows, args.output_format)
            with temp.open('rb') as f:
                shutil.copyfileobj(f, sys.stdout.buffer)
            sys.stdout.buffer.flush()
    else:
        with atomic_destination(args.output) as temp:
            output_hash = write_output(temp, sorted_rows, args.output_format)
    manifest['summary'] = {
        **input_stats,
        'unique_ips': len(rows),
        'public_evidence_status': dict(Counter(r['public_evidence_status'] for r in rows.values())),
        'threat_source_coverage': local_coverage,
        'available_threat_sources': available_threat_sources,
        'unavailable_threat_sources': unavailable_threat_sources,
        'publisher_stale_sources': sorted(
            k for k, v in auto_meta.items() if v['publisher_freshness'] == 'STALE'
        ),
        'output_sha256': output_hash,
        'output_columns': len(sorted_rows[0]),
        'unavailable_sources': len(unavailable),
    }
    if args.manifest:
        with atomic_destination(args.manifest) as tmp:
            tmp.write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    stream = sys.stderr if args.output == Path('-') else sys.stdout
    print(json.dumps(manifest['summary'], indent=2), file=stream)
    print(args.output_format.upper() + ': ' + str(args.output), file=stream)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, csv.Error, zipfile.BadZipFile, EOFError, sqlite3.Error) as exc:
        sys.exit(f'ERROR: {exc}')
