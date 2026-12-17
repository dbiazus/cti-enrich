#!/usr/bin/env python3
"""Measure v2 vs v3 cold/warm against synthetic source snapshots, offline."""
import argparse
import gzip
import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def make_snapshot(cache, name, fmt, lines):
    """Store synthetic records as a valid v2/v3 content-addressed cache."""
    payload = gzip.compress(''.join(lines).encode(), mtime=0)
    digest = hashlib.sha256(payload).hexdigest()
    (cache / f'{name}-{digest}.gz').write_bytes(payload)
    (cache / f'{name}.json').write_text(json.dumps({
        'url': 'synthetic fixture', 'sha256': digest, 'bytes': len(payload),
        'format': fmt, 'fetched_utc': datetime.now(timezone.utc).isoformat(),
    }))


def run_once(script, cache, targets, output):
    """Time an offline CLI operation and fail if it does not exit cleanly."""
    start = time.perf_counter()
    job = subprocess.run([
        sys.executable, str(script), str(targets), '--offline',
        '--cache-dir', str(cache), '--auto-source', 'bgp4',
        '--auto-source', 'ip2asn', '--stable-output', '-o', str(output),
    ], capture_output=True, text=True, check=False)
    elapsed = time.perf_counter() - start
    if job.returncode:
        raise RuntimeError(job.stderr)
    return elapsed


def main():
    """Generate private-address-only fixtures and compare exact result bytes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--records', type=int, default=250_000,
                        help='Rows per source (1 to 1,048,576)')
    parser.add_argument('--targets', type=int, default=10_000)
    args = parser.parse_args()
    if not 1 <= args.records <= 1_048_576 or not 1 <= args.targets <= 100_000:
        parser.error('Record or target count out of range')
    base = int(ipaddress.IPv4Address('10.0.0.0'))
    addr = lambda offset: str(ipaddress.IPv4Address(base + offset))
    with tempfile.TemporaryDirectory(prefix='cti-benchmark-') as td:
        root = Path(td)
        cache = root / 'cache'
        cache.mkdir()
        make_snapshot(cache, 'bgp4', 'bgp',
                      (f'{addr(i*16)} 28 {64496+i%16}\n' for i in range(args.records)))
        make_snapshot(cache, 'ip2asn', 'ip2asn',
                      (f'{addr(i*16)}\t{addr(i*16+15)}\t{64496+i%16}\tZZ\tSynthetic\n'
                       for i in range(args.records)))
        rng = random.Random(42)
        targets = root / 'ips.txt'
        outputs = {key: root / f'{key}.csv' for key in ('v2', 'cold', 'warm')}
        old = ROOT / 'reference' / 'cti_enrich_v2.py'
        new = ROOT / 'cti_enrich.py'
        results = {'dataset_records_per_source': args.records, 'network': 'synthetic/offline'}
        targets.write_text(addr(5)+'\n')
        results['one_ip_seconds'] = {
            'v2_scan': run_once(old, cache, targets, outputs['v2']),
            'v3_cold': run_once(new, cache, targets, outputs['cold']),
            'v3_warm': run_once(new, cache, targets, outputs['warm']),
        }
        assert outputs['v2'].read_bytes() == outputs['cold'].read_bytes() == outputs['warm'].read_bytes()
        offsets = rng.sample(range(1 << 24), args.targets)
        targets.write_text(''.join(addr(i)+'\n' for i in offsets))
        results['batch'] = {
            'targets': args.targets,
            'v2_scan_seconds': run_once(old, cache, targets, outputs['v2']),
            'v3_warm_seconds': run_once(new, cache, targets, outputs['warm']),
        }
        assert outputs['v2'].read_bytes() == outputs['warm'].read_bytes()
        results['byte_equivalence'] = True
        results['derived_index_bytes'] = sum(p.stat().st_size for p in cache.rglob('*.sqlite3'))
        print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
