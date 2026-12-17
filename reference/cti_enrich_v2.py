#!/usr/bin/env python3
"""Generic defensive IP intelligence enrichment. Python 3.10+, standard library only.
Only required input: a list of IPv4/IPv6 addresses (TXT or CSV).
Downloads publisher bulk snapshots by default, never sends target IPs to third parties.
Optional ABUSECH_AUTH_KEY enables authenticated feeds; missing sources stay explicit.
Review each publisher's terms before professional use or redistribution.
"""
import argparse
import math
import shutil
from bisect import bisect_left
import os
import tempfile
import time
import urllib.request
import csv
import gzip
import hashlib
import io
import ipaddress as iplib
import json
import re
import sys
import zipfile
from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta, date
from pathlib import Path
from urllib.parse import urlsplit, quote

VERSION = '2.0.0'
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
        for b in iter(lambda: f.read(1024*1024), b''):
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
    not accepted. No DNS or network requests are performed.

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
    return str(a)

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
        counters for parsed input rows and duplicates.

    Raises:
        ValueError: Empty input, duplicate headers, invalid IPs or
            inconsistent row width.
    """
    unique = {}
    total = 0
    with text(path) as f:
        # First non-comment row decides whether this is a header or plain list.
        first = None
        for line in f:
            if line.strip() and not line.lstrip().startswith('#'):
                first = line
                break
        if first is None:
            raise ValueError('Empty input')
        import itertools
        delimiter = ';' if ';' in first and ',' not in first else ','
        reader = csv.reader(itertools.chain([first],f), delimiter=delimiter)
        header = next(reader)
        names = [value.strip().lower() for value in header]
        ip_column = next((names.index(name) for name in IP_KEYS if name in names), None)
        if ip_column is not None:
            if len(names) != len(set(names)):
                raise ValueError('Duplicate input header')
            iterable = reader
        else:
            ip_column = 0
            if len(header)!=1:
                raise ValueError('Headerless input must contain exactly one IP per row')
            iterable = itertools.chain([header],reader)
        width = len(header)
        for row in iterable:
            if not row or not any(v.strip() for v in row) or row[0].lstrip().startswith('#'):
                continue
            if len(row)!=width:
                raise ValueError(f'{path}: malformed input row near line {reader.line_num}')
            try:
                ip=address(row[ip_column])
            except ValueError as exc:
                raise ValueError(f'{path}: invalid IP near line {reader.line_num}: {exc}') from None
            total += 1
            unique[ip] = None
    if not unique:
        raise ValueError('Empty input')
    return list(unique), {'input_rows':total,'duplicate_rows':total-len(unique)}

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
    return '|'.join(sorted({str(v) for v in values if str(v).strip() and str(v).lower() not in {'none','null'}}))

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
        hi = bisect_left(values, start + (1 << (net.max_prefixlen-net.prefixlen)), lo)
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
        if start.version != end.version or int(start)>int(end):
            raise ValueError('Invalid address range')
        if start.version not in self.index:
            return ()
        values, ips=self.index[start.version]
        lo=bisect_left(values,int(start))
        hi=bisect_left(values,int(end)+1,lo)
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

def bgp_matches(path, index):
    """Find the longest observed prefix and origin set per target.

    Parse CAIDA pfx2as rows as prefix, length and origin expression.
    Merge origins from repeated equally specific matches; ignore default
    routes. Origin expressions are retained rather than resolving owners.

    Returns:
        Tuple of target -> (network, set of origin strings) and the
        number of parsed snapshot rows.

    Raises:
        ValueError: Empty snapshot or invalid prefix/origin syntax.
    """
    matches = {}
    n = 0
    with text(path) as f:
        for line in f:
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            p, length, origins = line.split()
            net = iplib.ip_network(f'{p}/{length}', strict=True)
            if not re.fullmatch(r'\d+(?:[_,]\d+)*', origins):
                raise ValueError(f'{path}: unexpected origin syntax')
            n += 1
            if not net.prefixlen:
                continue
            for ip in index.matching(net):
                old = matches.get(ip)
                if old is None or net.prefixlen > old[0].prefixlen:
                    matches[ip] = (net, set(origins.split('_')))
                elif net.prefixlen == old[0].prefixlen:
                    old[1].update(origins.split('_'))
    if not n:
        raise ValueError(f'{path}: empty BGP feed')
    return matches, n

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
        if kind in {'ip','ipv4','ipv6'}:
            return address(value)
    except ValueError:
        pass
    return None

def abuse_matches(path, targets, kind):
    """Match local ThreatFox or URLhaus CSV records to target IPs.

    Args:
        path: Raw publisher CSV or a supported compressed CSV archive.
        targets: Set of canonical target IP strings.
        kind: threatfox or urlhaus.

    Returns:
        Tuple of target-to-record-list mapping and parsed record count.
        URLhaus matches only IP-literal URL hosts; ThreatFox matches IP
        indicators only. No DNS or URL requests are made.

    Raises:
        ValueError: Unexpected field count or empty dataset.
    """
    fields = ('first_seen_utc,ioc_id,ioc_value,ioc_type,threat_type,fk_malware,malware_alias,malware_printable,last_seen_utc,confidence_level,is_compromised,reference,tags,anonymous,reporter' if kind == 'threatfox' else 'id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter').split(',')
    found = defaultdict(list)
    n = 0
    with text(path) as f:
        for row in csv.reader(f, skipinitialspace=True):
            if not row or row[0].lstrip().startswith('#'):
                continue
            if [v.strip() for v in row] == fields:
                continue
            if len(row) != len(fields):
                raise ValueError(f'{path}: unexpected CSV field count: {len(row)}')
            r = dict(zip(fields, (v.strip() for v in row)))
            n += 1
            if kind == 'threatfox':
                ip = ioc_ip(r['ioc_value'], r['ioc_type'])
            else:
                try:
                    ip = address(urlsplit(r['url']).hostname or '')
                except ValueError:
                    ip = None
            if ip in targets:
                found[ip].append(r)
    if not n:
        raise ValueError(f'{path}: empty IOC dataset')
    return found, n

def csv_safe(value):
    # Prevent formula injection when untrusted feed text is opened in Excel.
    """Escape formula-like string values for spreadsheet-oriented CSV output.

    Strings beginning (after whitespace) with =, +, - or @ receive a
    leading apostrophe. Non-string values and other strings are unchanged.
    JSONL uses the original values instead.
    """
    if isinstance(value,str) and value.lstrip().startswith(('=','+','-','@')):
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

class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    """Redirect handler limiting publisher downloads to HTTPS on the same host.

    This prevents forwarding authentication paths to a different host.
    """
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Avoid leaking authentication paths through cross-host redirects.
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

def stream_download(url, path, limit=256*1024*1024):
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
    req = urllib.request.Request(url, headers={'User-Agent':f'CTI-Enrichment/{VERSION}','Accept-Encoding':'identity'})
    size=0; started=last=time.monotonic()
    with OPENER.open(req, timeout=90) as response, path.open('wb') as f:
        length=int(response.headers.get('Content-Length') or 0)
        if length>limit: raise ValueError('Download exceeds size limit')
        while True:
            chunk=response.read(256*1024)
            if not chunk: break
            size+=len(chunk)
            if size>limit: raise ValueError('Download exceeds size limit')
            f.write(chunk)
            now=time.monotonic()
            if now-last>=5:
                print(f'  {size/1e6:.1f} MB | {size*8/max(now-started,1)/1e6:.2f} Mbps',file=sys.stderr,flush=True)
                last=now
        if not size or (length and size!=length): raise ValueError('Empty or incomplete download')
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
    """
    directory, peer = ('routeviews-prefix2as','rv2') if version==4 else ('routeviews6-prefix2as','rv6')
    for back in range(4):
        date=day-timedelta(days=back)
        folder=f'https://data.caida.org/datasets/routing/{directory}/{date:%Y/%m}/'
        with tempfile.TemporaryDirectory(dir=cache_dir) as td:
            path=Path(td)/'index.html'
            stream_download(folder,path,limit=16*1024*1024)
            html=path.read_text(encoding='utf-8',errors='replace')
        pattern=rf'routeviews-{peer}-{date:%Y%m%d}-\d{{4}}\.pfx2as\.gz'
        candidates=sorted(set(re.findall(pattern,html)))
        if candidates: return folder+candidates[-1]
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
            v=line.strip()
            if not v or v.startswith(('#',';','%')): continue
            attrs = {}
            if fmt=='spamhaus':
                record=json.loads(v)
                if 'cidr' not in record:
                    if 'timestamp' in record or 'copyright' in record: continue
                    raise ValueError('Unexpected Spamhaus record')
                v=record['cidr']
                attrs = {'sbl_id': record.get('sblid'), 'rir': record.get('rir')}
            elif fmt=='ipsum':
                bits=v.split()
                if len(bits)!=2 or not bits[1].isdigit(): raise ValueError('Unexpected IPsum record')
                v=bits[0]
                attrs = {'list_count': int(bits[1])}
            elif fmt=='dshield':
                # Start IP, end IP, prefix length, counts and metadata.
                parts=v.split()
                if len(parts)>=3 and parts[0].lower() in ('start','startip','start_ip'): continue
                if len(parts)<3 or not parts[2].isdigit(): raise ValueError('Unexpected DShield record')
                v=parts[0]+'/'+parts[2]
                net=iplib.ip_network(v,strict=True)
                if iplib.ip_address(parts[1])!=net.broadcast_address: raise ValueError('DShield range mismatch')
            else:
                v=v.split('#',1)[0].strip()
            if not v: continue
            net=iplib.ip_network(v,strict=True)
            if net.prefixlen==0: raise ValueError('Default route not accepted as threat indicator')
            yield net, attrs

def parse_feed_networks(path, fmt='plain'):
    """Yield only network objects from the selected indicator-feed parser."""
    for net, _ in parse_feed_records(path, fmt):
        yield net

def validate_download(path,fmt):
    # Full parse before committing to cache, even when no input IP matches.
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
    empty=PrefixIndex([])
    if fmt in ('threatfox','urlhaus'):
        return abuse_matches(path,set(),fmt)[1]
    if fmt=='bgp': return bgp_matches(path,empty)[1]
    if fmt in ('ip2asn','aws_ranges'): return context_matches(path,empty,fmt)[1]
    count=sum(1 for _ in parse_feed_networks(path,fmt))
    # A header-only feed may be valid, but cannot be distinguished reliably
    # from a truncated response for all publishers. Fail closed.
    if not count: raise ValueError('Empty indicator feed')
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
    state = ('PINNED_DATE' if pinned else
             'UNKNOWN' if age is None else
             'STALE' if age > max_hours else 'FRESH')
    return {'cache_age_hours': round(age, 3) if age is not None else None,
            'freshness': state, 'max_age_hours': max_hours}

def context_matches(path,index,fmt):
    """Correlate non-threat network context with requested IPs.

    Args:
        path: IPtoASN range TSV or AWS IP ranges JSON.
        index: PrefixIndex for the target list.
        fmt: ip2asn or aws_ranges.

    Returns:
        Tuple of target-to-field/value-set mapping and parsed record count.

    Raises:
        ValueError: Unknown format, empty dataset or malformed range.

    Context matches do not increment the threat-evidence count.
    """
    found = defaultdict(lambda: defaultdict(set))
    n=0
    with text(path) as f:
        if fmt=='ip2asn':
            for line in f:
                if not line.strip() or line.startswith('#'):
                    continue
                parts=line.rstrip('\r\n').split('\t',4)
                if len(parts)!=5 or not parts[2].isdigit():
                    raise ValueError('Unexpected IPtoASN TSV row')
                start,end=iplib.ip_address(parts[0]),iplib.ip_address(parts[1])
                matched=index.matching_range(start,end)
                n+=1
                for ip in matched:
                    for k,v in zip(('range_start','range_end','asn','country_code','as_description'),parts):
                        found[ip][k].add(v)
        elif fmt=='aws_ranges':
            data=json.load(f)
            if not isinstance(data.get('prefixes'),list) or not isinstance(data.get('ipv6_prefixes'),list):
                raise ValueError('Unexpected AWS range JSON')
            for item in data['prefixes']+data['ipv6_prefixes']:
                net=iplib.ip_network(item.get('ip_prefix') or item.get('ipv6_prefix'),strict=True)
                n+=1
                for ip in index.matching(net):
                    found[ip]['prefix'].add(str(net))
                    for k in ('region','service','network_border_group'):
                        if k in item:
                            found[ip][k].add(str(item[k]))
        else:
            raise ValueError('Unknown network context parser')
    if not n:
        raise ValueError('Empty network context dataset')
    return found,n


class Cache:
    """Manage content-addressed publisher datasets and retrieval metadata.

    Each source has a JSON sidecar pointing to a SHA-256-named file.
    Acquisition verifies cached bytes, validates new downloads before
    publication, and distinguishes freshness, offline hits and fallbacks.
    Historical snapshot files are retained for exact-manifest replay.
    """
    def __init__(self,args):
        """Initialize the cache directory and lazy credential state.

        Args:
            args: Parsed CLI namespace containing cache and refresh policies.
        """
        self.root=args.cache_dir.resolve(); self.root.mkdir(parents=True,exist_ok=True)
        self.args=args; self.key=None

    def replay(self,name,ext,fmt):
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
        record = previous.get('sources',{}).get(label)
        if not record or 'cache_status' not in record:
            raise ValueError('Source not available as an automatic snapshot in the replay manifest')
        digest = record.get('sha256','')
        basename = record.get('file','')
        pattern = rf'{re.escape(name)}(?:_\d{{4}}-\d{{2}}-\d{{2}})?-{re.escape(digest)}\.{re.escape(ext)}'
        if (record.get('format') != fmt or not re.fullmatch(r'[a-f0-9]{64}',digest) or
                not re.fullmatch(pattern,basename)):
            raise ValueError('Invalid snapshot metadata in replay manifest')
        path=self.root/basename
        if not path.resolve().is_relative_to(self.root) or not path.is_file() or sha(path)!=digest:
            raise ValueError('Replay snapshot missing or checksum mismatch')
        max_age = self.args.source_max_ages.get(name, self.args.max_age_hours)
        # A pinned replay still reports actual cache age.
        return path,{**record,**freshness(record,max_age),
                     'cache_status':'REPLAY','replay_pinned':True}

    def acquire(self,name,template,ext,fmt,day=None):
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
            return self.replay(name,ext,fmt)
        label=name+('_'+day.isoformat() if day else '')
        side=self.root/(label+'.json')
        cached = None
        max_age = self.args.source_max_ages.get(name, self.args.max_age_hours)
        if side.exists():
            try:
                record=json.loads(side.read_text())
                if record['format']!=fmt or not re.fullmatch(r'[a-f0-9]{64}',record['sha256']):
                    raise ValueError('Invalid cache metadata')
                path=self.root/(label+'-'+record['sha256']+'.'+ext)
                if sha(path)!=record['sha256']:
                    raise ValueError('Cache checksum mismatch')
                # Cached bytes have already been validated at acquisition. The
                # enrichment pass parses them again; do not parse a third time.
                cached=(path, {**record, **freshness(record,max_age,bool(day))})
            except (OSError,ValueError,KeyError,TypeError):
                pass
        if cached:
            path, record = cached
            if self.args.offline or (not self.args.refresh and record['freshness'] in {'FRESH','PINNED_DATE'}):
                status = 'HIT' if record['freshness'] in {'FRESH','PINNED_DATE'} else 'STALE_OFFLINE'
                return path, {**record,'cache_status':status}
        if self.args.offline:
            raise ValueError('Missing or invalid cached source')
        try:
            return self.fetch(name,label,side,template,ext,fmt,day,max_age)
        except Exception as exc:
            if cached and self.args.stale_if_error:
                path, record = cached
                # Never log URLs from transport errors, which can contain keys.
                return path,{**record,'cache_status':'FALLBACK','refresh_error':type(exc).__name__}
            if isinstance(exc, ValueError):
                raise
            raise ValueError('Acquisition failed: '+type(exc).__name__) from None

    def fetch(self,name,label,side,template,ext,fmt,day,max_age):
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
        if fmt=='bgp':
            version=int(name[-1]); template=discover_bgp(version,day or datetime.now(timezone.utc).date(),self.root)
        url=template
        if '{key}' in template:
            if self.key is None:
                self.key=os.environ.get('ABUSECH_AUTH_KEY','').strip()
            if not self.key: raise ValueError('ABUSECH_AUTH_KEY not available')
            url=template.replace('{key}',quote(self.key,safe=''))
        with tempfile.TemporaryDirectory(dir=self.root,prefix='.partial-') as td:
            path=Path(td)/('dataset.'+ext)
            try:
                size=stream_download(url,path)
                records=validate_download(path,fmt)
            except Exception as exc:
                code=getattr(exc,'code',None)
                raise ValueError('Download or validation failed: '+type(exc).__name__+(f' HTTP {code}' if isinstance(code,int) else '')) from None
            digest=sha(path)
            dest=self.root/(label+'-'+digest+'.'+ext)
            record={'url':template,'sha256':digest,'bytes':size,'records':records,'fetched_utc':utc(),'format':fmt,'cache_status':'DOWNLOADED'}
            if fmt=='bgp': record['snapshot_filename']=template.rsplit('/',1)[-1]
            path.replace(dest)
            tmp=Path(td)/'meta.json'; tmp.write_text(json.dumps(record,indent=2)); tmp.replace(side)
        return dest,{**record,**freshness(record,max_age,bool(day))}

def auto_label(name):
    """Map an automatic source name to its output and manifest prefix."""
    return ('local_'+name if name in ('threatfox','urlhaus') else
            'local_bgp_'+name if name in ('bgp4','bgp6') else
            'network_'+name if name in ('ip2asn','aws_ranges') else 'feed_'+name)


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
    sources={}; failures={}; formats={}
    cache=Cache(args)
    selected=args.auto_source or AUTO_NAMES
    if args.replay_data is not None:
        labels = {auto_label(name):name for name in AUTO_NAMES}
        previous = args.replay_data
        available = [labels[label] for label,record in previous.get('sources',{}).items()
                     if label in labels and 'cache_status' in record]
        missed = [labels[label] for label in previous.get('unavailable_sources',{}) if label in labels]
        selected = args.auto_source or (available+missed)
        if not selected:
            raise ValueError('Replay manifest contains no automatic sources')
    manual={name for name,_ in args.feed}
    if args.replay_data is not None:
        overrides = manual | {name for name,_ in args.bgp}
        if args.threatfox: overrides.add('threatfox')
        if args.urlhaus: overrides.add('urlhaus')
        if overrides.intersection(selected):
            raise ValueError('Manual source overrides conflict with the replay snapshot selection')
    for name in dict.fromkeys(selected):
        if name in manual or (name=='threatfox' and args.threatfox) or (name=='urlhaus' and args.urlhaus) or any(name==n for n,_ in args.bgp): continue
        label=auto_label(name)
        print(f'[{name}] checking cache',file=sys.stderr,flush=True)
        try:
            if name in ('bgp4','bgp6'):
                path,record=cache.acquire(name,'','gz','bgp',args.bgp_date)
                args.bgp.append((name,path))
            else:
                url,ext,fmt=AUTO_SOURCES[name]
                path,record=cache.acquire(name,url,ext,fmt)
                if name in ('threatfox','urlhaus'): setattr(args,name,path)
                elif fmt in ('ip2asn','aws_ranges'): args.network_sources.append((name,path,fmt))
                else: args.feed.append((name,path)); formats[name]=fmt
            sources[label]=record
            print(f'[{name}] {record["cache_status"]} | {record["freshness"]}',file=sys.stderr,flush=True)
        except Exception as exc:
            # Credential-bearing transport errors are sanitized by acquire().
            reason=str(exc) if isinstance(exc,ValueError) else type(exc).__name__
            failures[label]={'status':'UNAVAILABLE','reason':reason}
            print(f'[{name}] unavailable: {reason}',file=sys.stderr,flush=True)
    if failures and args.strict_downloads:
        raise ValueError('One or more requested sources unavailable; see diagnostics')
    return sources,failures,formats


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
    if not sep or not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_]*', name) or fmt not in {'plain','spamhaus','ipsum','dshield'}:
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
    fd, temp = tempfile.mkstemp(prefix='.'+path.name+'.', dir=path.parent)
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
        with path.open('w',encoding='utf-8',newline='') as f:
            for row in records:
                f.write(json.dumps(row,ensure_ascii=False,separators=(',',':'))+'\n')
    else:
        with path.open('w',encoding='utf-8-sig',newline='') as f:
            writer=csv.DictWriter(f,fieldnames=list(records[0]))
            writer.writeheader()
            writer.writerows({k:csv_safe(v) for k,v in row.items()} for row in records)
    return sha(path)


def auto_fields(label):
    """Return the source-specific value suffixes used for unavailable feeds.

    This keeps automatic-source columns present when acquisition fails.
    The status suffix is set separately by the caller.
    """
    if label=='network_ip2asn':
        return ('sha256','range_start','range_end','asn','country_code','as_description')
    if label=='network_aws_ranges':
        return ('sha256','prefix','region','service','network_border_group')
    if label.startswith('local_bgp_'):
        return ('sha256','prefix','origins')
    if label=='local_threatfox':
        return ('sha256','record_count','ioc_id','ioc_type','threat_type','malware_printable','first_seen_utc','last_seen_utc','confidence_level','is_compromised','reporter','tags','reference_domains')
    if label=='local_urlhaus':
        return ('sha256','record_count','id','dateadded','last_online','url_status','threat','tags','reporter')
    if label=='feed_ipsum':
        return ('sha256','matched_prefixes','list_count')
    if label in ('feed_spamhaus4','feed_spamhaus6'):
        return ('sha256','matched_prefixes','sbl_id','rir')
    return ('sha256','matched_prefixes')


def main():
    """Parse CLI arguments, validate option combinations and run enrichment.

    The required argument is an IP list path or "-" for standard input.
    Configure source acquisition, cache/replay policy, output format and
    optional local datasets; spool stdin to a temporary file if necessary.
    """
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('input', type=Path, help='TXT/CSV IP list, with or without header; - for stdin')
    p.add_argument('-o','--output', type=Path, help='Output file (default INPUT.enriched.csv/jsonl), or - for stdout')
    p.add_argument('--output-format', choices=('csv','jsonl'), default='csv')
    p.add_argument('--stable-output', action='store_true', help='Leave runtime timestamp blank in rows; retain it in manifest')
    p.add_argument('--feed', action='append', type=pair, default=[], help='Local reputation/behavioral IP or CIDR list, NAME=PATH; repeatable')
    p.add_argument('--feed-format', action='append', type=feed_format, default=[], help='Parser for a manual --feed: NAME=FORMAT')
    p.add_argument('--report', action='append', type=pair, default=[], help='Local report IOC IP/CIDR list, NAME=PATH; repeatable')
    p.add_argument('--bgp', action='append', type=pair, default=[], help='Local CAIDA pfx2as snapshot, LABEL=PATH; repeatable')
    p.add_argument('--attributes', action='append', type=pair, default=[], help='Preprocessed per-IP CSV e.g. RPKI/RIR/RIS, LABEL=PATH; repeatable')
    p.add_argument('--threatfox', type=Path, help='Local raw 15-column full CSV or CSV ZIP')
    p.add_argument('--urlhaus', type=Path, help='Local raw 9-column recent CSV or CSV ZIP')
    p.add_argument('--manifest', type=Path, help='JSON audit manifest (default adjacent to output; stdout requires explicit path)')
    p.add_argument('--auto', dest='auto', action='store_true', default=True, help='Acquire public bulk snapshots automatically (default)')
    p.add_argument('--no-auto', dest='auto', action='store_false', help='Use only explicitly supplied local feeds')
    p.add_argument('--auto-source', action='append', choices=AUTO_NAMES, help='Select a subset of automatic sources (repeatable)')
    p.add_argument('--cache-dir', type=Path, default=Path(os.environ.get('XDG_CACHE_HOME',str(Path.home()/'.cache')))/'cti-enrich', help='Dataset cache directory (default ~/.cache/cti-enrich or XDG_CACHE_HOME)')
    p.add_argument('--replay-manifest', type=Path, help='Use exact automatic snapshot digests from a past manifest; offline only')
    p.add_argument('--refresh', action='store_true', help='Fetch new snapshots instead of reusing the cache')
    p.add_argument('--offline', action='store_true', help='With --auto, require cached datasets; never access network')
    p.add_argument('--max-age-hours', type=nonnegative_hours, default=24.0, help='Maximum automatic cache age before refreshing (default 24h)')
    p.add_argument('--source-max-age', action='append', type=source_age, default=[], help='Override freshness policy for an automatic source: NAME=HOURS')
    p.add_argument('--stale-if-error', action='store_true', help='Explicitly allow a verified cached snapshot if refresh fails; manifest records fallback')
    p.add_argument('--strict-downloads', action='store_true', help='Abort if any requested automatic source is unavailable')
    p.add_argument('--bgp-date', type=date.fromisoformat, help='Optional UTC date for CAIDA snapshot (nearest available day on or before date)')
    args = p.parse_args()
    args.network_sources=[]
    if (args.refresh or args.auto_source or args.strict_downloads or args.bgp_date) and not args.auto:
        p.error('Automatic acquisition options require --auto')
    if args.refresh and args.offline: p.error('--refresh conflicts with --offline')
    args.replay_data = None
    if args.replay_manifest:
        if not (args.auto and args.offline):
            p.error('--replay-manifest requires --auto --offline')
        if args.bgp_date or args.refresh or args.stale_if_error:
            p.error('Replay conflicts with BGP date, refresh and fallback options')
        args.replay_data = json.loads(args.replay_manifest.read_text(encoding='utf-8'))
        if not isinstance(args.replay_data,dict) or not isinstance(args.replay_data.get('sources'),dict):
            p.error('Invalid replay manifest')
    args.source_max_ages = dict(args.source_max_age)
    args.manual_formats = dict(args.feed_format)
    if set(args.manual_formats) - {name for name,_ in args.feed}:
        p.error('--feed-format must refer to a supplied --feed')
    if not args.auto and (args.source_max_age or args.stale_if_error):
        p.error('Cache age overrides and fallback require --auto')
    if args.output is None:
        stem=args.input.stem if args.input != Path('-') else 'stdin'
        args.output=args.input.with_name(stem+'.enriched.'+args.output_format)
    if not args.manifest and args.output != Path('-'):
        args.manifest=args.output.with_suffix('.manifest.json')
    if args.input == Path('-'):
        with tempfile.TemporaryDirectory(prefix='cti-input-') as td:
            args.input=Path(td)/'stdin.txt'
            args.input.write_text(sys.stdin.read(),encoding='utf-8')
            run(args,p)
    else:
        run(args,p)

def run(args,p):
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
    if args.auto and any(x is not None and x.resolve().is_relative_to(args.cache_dir.resolve()) for x in (args.output,args.manifest) if x != Path('-')):
        p.error('Output and manifest must be outside the dataset cache')
    paths = [args.input,args.threatfox,args.urlhaus,args.replay_manifest] + [x[1] for x in args.feed+args.report+args.bgp+args.attributes]
    paths = [x.resolve() for x in paths if x is not None]
    if args.output.resolve() in paths or (args.manifest and (args.manifest.resolve() in paths or args.manifest.resolve()==args.output.resolve())):
        p.error('Output/manifest must not overwrite input files')
    auto_meta, unavailable, formats = acquire_auto(args) if args.auto else ({},{},{})
    formats.update(args.manual_formats)
    targets = set(ips)
    manifest = {'version':VERSION,'schema_version':'2.0','python_version':sys.version.split()[0],'processed_utc':utc(),'sources':{},'limitations':['Only fixed publisher bulk downloads when enabled; no per-target requests or active probing.','Source match is not proof of malicious behavior.','Source overlap is not source independence.','Network ownership and routing context are not threat evidence.','No source match is not evidence of safety.']}
    manifest['unavailable_sources']=unavailable
    def meta(name, path, **kw):
        """Register a source digest and metadata, rejecting duplicate labels.

        Reuse the verified automatic-source digest when possible; otherwise
        hash the local file. Return the registered SHA-256 digest.
        """
        if name in manifest['sources']:
            raise ValueError(f'Duplicate source label: {name}')
        h = auto_meta.get(name,{}).get('sha256') or sha(path)
        manifest['sources'][name] = {**auto_meta.get(name,{}),'file':Path(path).name,'sha256':h,**kw}
        return h
    manifest['settings']={'offline':args.offline or not args.auto,'auto':args.auto,'refresh':args.refresh,
                          'max_age_hours':args.max_age_hours,'source_max_ages':args.source_max_ages,
                          'stale_if_error':args.stale_if_error,'output_format':args.output_format,
                          'stable_output':args.stable_output,'manual_formats':args.manual_formats}
    meta('input', args.input)
    if args.replay_manifest:
        meta('replay_manifest',args.replay_manifest)
    rows = {}
    for ip in ips:
        a=iplib.ip_address(ip)
        rows[ip]={'ip':ip,'ip_version':a.version,'is_global':a.is_global,
                  'is_private':a.is_private,'is_loopback':a.is_loopback,
                  'is_link_local':a.is_link_local,'is_multicast':a.is_multicast}
    def apply_csv(path,label):
        """Join an optional per-IP attribute CSV under a namespaced label.

        Require unique canonical IPs and stable headers. Missing target rows
        are explicitly marked NOT_COVERED. These attributes are context and
        are not counted as reputation or threat matches.
        """
        seen=set(); records={}; headers=None
        for ip,r,k,fields in read_ip_csv(path):
            if ip in seen:
                raise ValueError(f'{path}: duplicate IP {ip}')
            seen.add(ip)
            if headers is None:
                headers=[x for x in fields if x!=k]
            if ip in targets:
                records[ip]=r
        if headers is None:
            raise ValueError(f'{path}: empty attribute file')
        digest=meta(label,path,records=len(seen),matched=len(records),kind='context')
        for ip,row in rows.items():
            match=records.get(ip)
            row[f'{label}_coverage']='ROW_PRESENT' if match is not None else 'NOT_COVERED'
            row[f'{label}_file_sha256']=digest
            for col in headers:
                dest=f'{label}_{col}'
                if dest in row:
                    raise ValueError(f'Column collision: {dest}')
                row[dest]=match[col] if match is not None else ''
    for name,path in args.attributes:
        apply_csv(path,'attr_'+name)
    index = PrefixIndex(ips)
    for name,path,fmt in args.network_sources:
        label='network_'+name
        found,n=context_matches(path,index,fmt)
        digest=meta(label,path,records=n,matched=len(found),kind='context',format=fmt)
        fields=('range_start','range_end','asn','country_code','as_description') if fmt=='ip2asn' else ('prefix','region','service','network_border_group')
        for ip,row in rows.items():
            match=found.get(ip,{})
            row[label+'_status']='MATCH' if match else 'NO_MATCH_IN_SNAPSHOT'
            row[label+'_sha256']=digest
            for field in fields:
                row[label+'_'+field]=pack(match.get(field,()))
    newmatches = defaultdict(set)
    for prefix,sources in [('feed_',args.feed),('report_',args.report)]:
        for name,path in sources:
            label=prefix+name
            fmt = formats.get(name, 'plain') if prefix=='feed_' else 'plain'
            found,n,details=list_matches(path,index,fmt)
            digest=meta(label,path,records=n,matched=len(found),kind=prefix.rstrip('_'), format=fmt)
            for ip,row in rows.items():
                row[label+'_status']='MATCH' if ip in found else 'NO_MATCH_IN_SNAPSHOT'
                row[label+'_sha256']=digest
                row[label+'_matched_prefixes']=pack(found.get(ip,()))
                if fmt == 'ipsum':
                    row[label+'_list_count']=max((int(v) for v in details[ip].get('list_count',())),default='') if ip in found else ''
                elif fmt == 'spamhaus':
                    for field in ('sbl_id','rir'):
                        row[label+'_'+field]=pack(details[ip].get(field,())) if ip in found else ''
                if ip in found:
                    newmatches[ip].add(label)
    for name,path in args.bgp:
        label='local_bgp_'+name
        found,n=bgp_matches(path,index)
        digest=meta(label,path,records=n,matched=len(found),kind='context')
        for ip,row in rows.items():
            match=found.get(ip)
            row[label+'_status']='OBSERVED' if match else 'NOT_OBSERVED_IN_SNAPSHOT'
            row[label+'_prefix']=str(match[0]) if match else ''
            row[label+'_origins']=pack(match[1]) if match else ''
            row[label+'_sha256']=digest
    for kind,path in [('threatfox',args.threatfox),('urlhaus',args.urlhaus)]:
        if not path: continue
        label='local_'+kind
        found,n=abuse_matches(path,targets,kind)
        digest=meta(label,path,records=n,matched=len(found),match_scope='IP literal only; no DNS or access to listed services')
        for ip,row in rows.items():
            rec=found.get(ip,[])
            row[label+'_status']='MATCH' if rec else 'NO_MATCH_IN_SNAPSHOT'
            row[label+'_record_count']=len(rec)
            row[label+'_sha256']=digest
            fields=('ioc_id','ioc_type','threat_type','malware_printable','first_seen_utc','last_seen_utc','confidence_level','is_compromised','reporter','tags') if kind=='threatfox' else ('id','dateadded','last_online','url_status','threat','tags','reporter')
            for field in fields:
                row[label+'_'+field]=pack(r[field] for r in rec)
            if kind=='threatfox':
                row[label+'_reference_domains']=pack(domain(r['reference']) for r in rec)
            if rec: newmatches[ip].add(label)
    available_threat_sources = len(args.feed)+len(args.report)+bool(args.threatfox)+bool(args.urlhaus)
    unavailable_threat_sources = sum(not label.startswith(('local_bgp_','network_')) for label in unavailable)
    local_coverage = ('PARTIAL' if available_threat_sources and unavailable_threat_sources else
                      'ASSESSED' if available_threat_sources else
                      'UNAVAILABLE' if unavailable_threat_sources else 'NOT_REQUESTED')
    # Stable core schema, including fields for unavailable automatic sources.
    for ip,row in rows.items():
        for label in unavailable:
            row[label+'_status']='UNAVAILABLE'
            for field in auto_fields(label):
                row.setdefault(label+'_'+field,'')
        row['matched_sources']=pack(newmatches[ip])
        row['matched_source_count']=len(newmatches[ip])
        row['threat_source_coverage']=local_coverage
        row['public_evidence_status']='MATCH_REPORTED' if newmatches[ip] else 'NO_MATCH_IN_ASSESSED_SOURCES' if available_threat_sources else 'NOT_ASSESSED'
        row['processed_utc']='' if args.stable_output else manifest['processed_utc']
    first=('ip','ip_version','is_global','is_private','is_loopback','is_link_local','is_multicast',
           'public_evidence_status','threat_source_coverage','matched_source_count','matched_sources')
    columns=list(first)+sorted(set(next(iter(rows.values())))-set(first))
    sorted_rows=[{k:r[k] for k in columns} for r in sorted(rows.values(),key=lambda r:(iplib.ip_address(r['ip']).version,int(iplib.ip_address(r['ip']))))]
    source_summary={}
    for label,record in manifest['sources'].items():
        if 'matched' in record:
            source_summary[label]={'status':'ASSESSED','matched_ips':record['matched'],
                                   'kind':record.get('kind','ioc'),'matched_ip_share_pct':round(100*record['matched']/len(ips),6)}
    for label in unavailable:
        source_summary[label]={'status':'UNAVAILABLE'}
    manifest['source_summary']=source_summary
    manifest['evidence_groups']=dict(Counter(row['public_evidence_status'] for row in rows.values()))
    manifest['limitations'].extend([
        'Cache freshness is time since retrieval, not necessarily time since publisher observation.',
        'An IP list alone cannot establish actual traffic, operator identity, exploit success, or campaign attribution.',
        'Feed/report source counts are not an independent-source confidence score.',
        'JSONL preserves raw feed strings; CSV escapes spreadsheet formula-like strings.'
    ])
    if args.output == Path('-'):
        with tempfile.TemporaryDirectory(prefix='cti-output-') as td:
            temp=Path(td)/('output.'+args.output_format)
            output_hash=write_output(temp,sorted_rows,args.output_format)
            with temp.open('rb') as f:
                shutil.copyfileobj(f,sys.stdout.buffer)
            sys.stdout.buffer.flush()
    else:
        with atomic_destination(args.output) as temp:
            output_hash=write_output(temp,sorted_rows,args.output_format)
    manifest['summary']={**input_stats,'unique_ips':len(rows),
                         'public_evidence_status':dict(Counter(r['public_evidence_status'] for r in rows.values())),
                         'threat_source_coverage':local_coverage,'available_threat_sources':available_threat_sources,
                         'unavailable_threat_sources':unavailable_threat_sources,
                         'output_sha256':output_hash,'output_columns':len(sorted_rows[0]),'unavailable_sources':len(unavailable)}
    if args.manifest:
        with atomic_destination(args.manifest) as tmp:
            tmp.write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    stream = sys.stderr if args.output == Path('-') else sys.stdout
    print(json.dumps(manifest['summary'],indent=2),file=stream)
    print(args.output_format.upper()+': '+str(args.output),file=stream)

if __name__=='__main__':
    try:
        main()
    except (ValueError,OSError,csv.Error,zipfile.BadZipFile,EOFError) as exc:
        sys.exit(f'ERROR: {exc}')
