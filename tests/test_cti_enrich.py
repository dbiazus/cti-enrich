# Copyright 2026 Daniel Biazus
# SPDX-License-Identifier: Apache-2.0
"""Offline tests using documentation-range IPs and synthetic source snapshots."""

import csv
import gzip
import hashlib
import http.client
import importlib.util
import io
import ipaddress
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "cti_enrich.py"
SPEC = importlib.util.spec_from_file_location("cti_enrich", SCRIPT)
cti = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cti)


def csv_bytes(rows):
    """Serialize fixture rows in the publishers' CSV formats."""
    stream = io.StringIO()
    csv.writer(stream).writerows(rows)
    return stream.getvalue().encode("utf-8")


def zip_csv(raw):
    """Wrap a synthetic CSV using the supported single-member ZIP format."""
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("data.csv", raw)
    return stream.getvalue()


class CTIEnrichTests(unittest.TestCase):
    """Exercise local correlation, acquisition policies, and audit outputs."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cache = self.root / "cache"
        self.cache.mkdir()
        self.input = self.root / "ips.txt"
        self.input.write_text(
            "192.0.2.10\n198.51.100.20\n2001:db8::42\n2001:0db8:0:0::42\n",
            encoding="utf-8",
        )

    def put_snapshot(self, name, raw, age_hours=1):
        """Create a hash-addressed automatic cache entry without downloading."""
        _, ext, fmt = cti.AUTO_SOURCES.get(name, ("", "gz", "bgp"))
        digest = hashlib.sha256(raw).hexdigest()
        (self.cache / f"{name}-{digest}.{ext}").write_bytes(raw)
        record = {
            "url": "fixture",
            "sha256": digest,
            "bytes": len(raw),
            "records": 1,
            "format": fmt,
            "fetched_utc": (datetime.now(timezone.utc) - timedelta(hours=age_hours)).isoformat(),
        }
        (self.cache / f"{name}.json").write_text(json.dumps(record), encoding="utf-8")
        return digest

    def populate_all_sources(self):
        """Create synthetic valid inputs for every built-in adapter."""
        self.put_snapshot(
            "spamhaus4",
            b'{"cidr":"192.0.2.0/24","sblid":"SBLTEST","rir":"example"}\n',
        )
        self.put_snapshot(
            "spamhaus6",
            b'{"cidr":"2001:db8::/48","sblid":"SBLTEST6","rir":"example"}\n',
        )
        self.put_snapshot("ipsum", b"192.0.2.10\t3\n")
        self.put_snapshot("dshield", b"192.0.2.0\t192.0.2.255\t24\t1\n")
        for name, (_, _, fmt) in cti.AUTO_SOURCES.items():
            if fmt == "plain":
                self.put_snapshot(name, b"192.0.2.10\n")
        self.put_snapshot(
            "ip2asn",
            gzip.compress(
                b"192.0.2.0\t192.0.2.255\t64496\tZZ\tFixture AS\n"
                b"2001:db8::\t2001:db8::ffff\t64497\tZZ\tFixture AS6\n"
            ),
        )
        self.put_snapshot(
            "aws_ranges",
            json.dumps(
                {
                    "prefixes": [
                        {
                            "ip_prefix": "192.0.2.0/24",
                            "region": "fixture",
                            "service": "AMAZON",
                            "network_border_group": "fixture",
                        }
                    ],
                    "ipv6_prefixes": [],
                }
            ).encode("utf-8"),
        )
        self.put_snapshot("cloudflare4", b"203.0.113.0/24\n")
        self.put_snapshot("cloudflare6", b"2001:db8:ffff::/48")
        self.put_snapshot("googlebot", self.google("198.51.100.64/27"))
        self.put_snapshot("tor_exit", b"203.0.113.99\n")
        self.put_snapshot("aof_exposure", self.aof("203.0.113.98"))
        for tool in ("artex", "cairn", "cyberstrikeai"):
            self.put_snapshot(f"aof_shodan_{tool}", self.shodan("203.0.113.97"))
        self.put_snapshot("aof_history", self.history("203.0.113.96"))
        self.put_snapshot("aof_reported", self.reported("203.0.113.95"))
        self.put_snapshot(
            "threatfox",
            zip_csv(
                csv_bytes(
                    [
                        [
                            "2026-01-01",
                            "1",
                            "192.0.2.10:123",
                            "ip:port",
                            "botnet_cc",
                            "unknown",
                            "",
                            "Fixture",
                            "2026-01-02",
                            "75",
                            "False",
                            "https://example.org/",
                            "fixture",
                            "False",
                            "test",
                        ]
                    ]
                )
            ),
        )
        self.put_snapshot(
            "urlhaus",
            csv_bytes(
                [
                    [
                        "1",
                        "2026-01-01",
                        "http://192.0.2.10/example",
                        "offline",
                        "2026-01-02",
                        "malware_download",
                        "fixture",
                        "https://example.org/",
                        "test",
                    ]
                ]
            ),
        )
        self.put_snapshot("bgp4", gzip.compress(b"192.0.2.0 24 64496\n198.51.100.0 24 64498\n"))
        self.put_snapshot("bgp6", gzip.compress(b"2001:db8:: 32 64497\n"))

    @staticmethod
    def google(*prefixes):
        """Return a crawler range file in Google's published layout."""
        entries = [{"ipv6Prefix" if ":" in x else "ipv4Prefix": x} for x in prefixes]
        return json.dumps({"creationTime": "2026-12-18T15:55:35.000000", "prefixes": entries}).encode()

    @staticmethod
    def aof(ip, network="hosting"):
        """Return one exposed-console row in the tracker's CSV layout."""
        return (
            "ip,tools,levels,network,domains,asn,org,country,first_seen,last_seen,c2,clusters\n"
            f"{ip},artex,confirmed,{network},,AS64496,Fixture,ZZ,2026-12-01,2026-12-19,,\n"
        ).encode()

    @staticmethod
    def shodan(ip, last_seen="2026-12-15"):
        """Return two services of one host, as the Shodan-based tracker lists them."""
        rows = "".join(f"{ip},{port},2026-11-17,{last_seen},x\n" for port in (80, 8787))
        return ("ip,port,first_seen,last_seen,title\n" + rows).encode()

    @staticmethod
    def history(*indicators):
        """Return a mixed indicator list; only addresses matter."""
        rows = "".join(
            f"host,{x},2026-11-13,u,s,medium,n,2026-12-01\n" for x in ("evil.example", *indicators)
        )
        head = "type,indicator,first_reported,source_url,source_name,confidence,notes,added\n"
        return (head + rows).encode()

    @staticmethod
    def reported(value, confidence="medium", review_by="2099-01-01"):
        """Return curated attack indicators with one address row."""
        return (
            "type,value,confidence,context,actor,source,source_url,reported,review_by,framework\n"
            "user_agent,artex/1.0,high,c,a,s,u,2026-11-09,,artex\n"
            f"ipv4,{value},{confidence},c,a,FBI PSA,u,2026-12-05,{review_by},artex cairn\n"
        ).encode()

    def decide(self, ips, *options, guards=True, **snapshots):
        """Run selected sources over a list and return (suggestion, reasons, direction) by IP."""
        if guards:
            for name, raw in (
                ("aws_ranges", b'{"prefixes": [], "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:1::/48"}]}'),
                ("cloudflare4", b"203.0.113.0/24\n"),
                ("cloudflare6", b"2001:db8:ffff::/48\n"),
                ("googlebot", self.google("66.249.64.0/27")),
            ):
                snapshots.setdefault(name, raw)
        for name, raw in snapshots.items():
            self.put_snapshot(name, raw)
        self.input.write_text("\n".join(ips) + "\n")
        selected = [x for name in snapshots for x in ("--auto-source", name)]
        result = self.cli(self.input, *selected, *options)
        self.assertEqual(result.returncode, 0, result.stderr)
        keys = ("block_suggestion", "block_reasons", "block_direction")
        return {ip: tuple(row[k] for k in keys) for ip, row in self.rows().items()}

    def cli(self, *args, **kwargs):
        """Invoke the command offline with an isolated cache directory."""
        env = dict(os.environ)
        env.pop("ABUSECH_AUTH_KEY", None)
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--cache-dir", str(self.cache), "--offline", *map(str, args)],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            **kwargs,
        )

    def rows(self, filename="ips.enriched.csv"):
        """Read output records keyed by canonical IP."""
        with (self.root / filename).open(encoding="utf-8-sig", newline="") as f:
            return {row["ip"]: row for row in csv.DictReader(f)}

    def manifest(self, filename="ips.enriched.manifest.json"):
        """Read the audit manifest for assertions."""
        return json.loads((self.root / filename).read_text(encoding="utf-8"))

    def test_all_automatic_adapters_and_context_separation(self):
        self.populate_all_sources()
        result = self.cli(self.input)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = self.rows()
        self.assertEqual(len(rows), 3)
        ipv4 = rows["192.0.2.10"]
        self.assertEqual(ipv4["network_ip2asn_asn"], "64496")
        self.assertEqual(rows["2001:db8::42"]["network_ip2asn_asn"], "64497")
        self.assertEqual(ipv4["network_aws_ranges_service"], "AMAZON")
        self.assertEqual(ipv4["feed_ipsum_list_count"], "3")
        self.assertEqual(ipv4["local_threatfox_tags"], "fixture")
        self.assertEqual(rows["198.51.100.20"]["local_bgp_bgp4_origins"], "64498")
        self.assertEqual(
            rows["198.51.100.20"]["public_evidence_status"],
            "NO_MATCH_IN_ASSESSED_SOURCES",
        )
        self.assertNotIn("network_", ipv4["matched_sources"])
        self.assertNotIn("local_bgp_", ipv4["matched_sources"])
        manifest = self.manifest()
        self.assertEqual(manifest["summary"]["duplicate_rows"], 1)
        self.assertEqual(manifest["summary"]["unavailable_sources"], 0)
        self.assertEqual(manifest["summary"]["available_threat_sources"], 13)
        self.assertEqual(len(manifest["sources"]) - 1, 26)
        self.assertEqual(
            manifest["summary"]["output_sha256"],
            cti.sha(self.root / "ips.enriched.csv"),
        )

    def test_unavailable_is_not_clean_and_schema_is_retained(self):
        result = self.cli(self.input)
        self.assertEqual(result.returncode, 0, result.stderr)
        row = self.rows()["192.0.2.10"]
        self.assertEqual(row["public_evidence_status"], "NOT_ASSESSED")
        self.assertEqual(row["threat_source_coverage"], "UNAVAILABLE")
        self.assertEqual(row["local_threatfox_status"], "UNAVAILABLE")
        self.assertIn("local_threatfox_tags", row)
        before = set(row)
        self.populate_all_sources()
        result = self.cli(self.input)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(self.rows()["192.0.2.10"]), before)

    def test_manifest_replay_pins_old_snapshot(self):
        self.populate_all_sources()
        first = self.cli(self.input, "--stable-output", "-o", "first.csv")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.put_snapshot("ipsum", b"198.51.100.20\t9\n")
        replay = self.cli(
            self.input,
            "--stable-output",
            "--replay-manifest",
            "first.manifest.json",
            "-o",
            "replay.csv",
        )
        self.assertEqual(replay.returncode, 0, replay.stderr)
        self.assertEqual(
            (self.root / "first.csv").read_bytes(),
            (self.root / "replay.csv").read_bytes(),
        )

    def test_stale_cache_and_strict_mode(self):
        self.put_snapshot("ipsum", b"192.0.2.10\t3\n", age_hours=72)
        result = self.cli(self.input, "--auto-source", "ipsum")
        self.assertEqual(result.returncode, 0, result.stderr)
        source = self.manifest()["sources"]["feed_ipsum"]
        self.assertEqual(source["freshness"], "STALE")
        self.assertEqual(source["cache_status"], "STALE_OFFLINE")
        failure = self.cli(
            self.input,
            "--auto-source",
            "feodo",
            "--strict-downloads",
            "-o",
            "strict.csv",
        )
        self.assertNotEqual(failure.returncode, 0)
        self.assertFalse((self.root / "strict.csv").exists())

    def test_local_only_and_stdin_jsonl(self):
        feed = self.root / "local.txt"
        feed.write_text("192.0.2.0/24\n", encoding="utf-8")
        result = self.cli(
            "-",
            "--no-auto",
            "--feed",
            f"fixture={feed}",
            "--output-format",
            "jsonl",
            "-o",
            "-",
            input="192.0.2.10\n",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        row = json.loads(result.stdout)
        self.assertEqual(row["ip"], "192.0.2.10")
        self.assertEqual(row["public_evidence_status"], "MATCH_REPORTED")
        self.assertEqual(row["matched_sources"], "feed_fixture")

    def test_input_and_prefix_boundaries(self):
        path = self.root / "header.csv"
        path.write_text("IP;ignored\n192.0.2.10;sample\n", encoding="utf-8")
        self.assertEqual(cti.load_input(path)[0], ["192.0.2.10"])
        index = cti.PrefixIndex(["192.0.2.10", "192.0.2.255", "2001:db8::42"])
        self.assertEqual(
            set(index.matching(ipaddress.ip_network("192.0.2.0/24"))),
            {"192.0.2.10", "192.0.2.255"},
        )
        self.assertEqual(
            list(
                index.matching_range(
                    ipaddress.ip_address("2001:db8::42"), ipaddress.ip_address("2001:db8::42")
                )
            ),
            ["2001:db8::42"],
        )

    def test_engines_agree_and_warm_index_is_reused(self):
        """SQLite (cold and warm) and scan must write identical, correct bytes."""
        self.populate_all_sources()
        # More-specific and equal route prefixes; default routes ignored.
        self.put_snapshot(
            "bgp4",
            gzip.compress(
                b"0.0.0.0 0 64490\n192.0.0.0 16 64491\n"
                b"192.0.2.0 24 64496\n192.0.2.0 24 64497_64498\n"
                b"198.51.100.0 24 64498\n"
            ),
        )
        self.put_snapshot(
            "ip2asn",
            gzip.compress(
                b"192.0.2.3\t192.0.2.16\t64496\tZZ\tFixture AS\n"
                b"192.0.2.10\t192.0.2.11\t64498\tZZ\tOverlap\n"
                b"2001:db8::1\t2001:db8::fffe\t64497\tZZ\tFixture AS6\n"
            ),
        )
        self.put_snapshot("ipsum", b"192.0.2.10\t3\n192.0.2.10\t9\n")
        raw = [
            "2026-01-01",
            "1",
            "192.0.2.10:123",
            "ip:port",
            "botnet_cc",
            "unknown",
            "",
            "Fixture",
            "2026-01-02",
            "75",
            "False",
            "https://example.org/",
            "fixture",
            "False",
            "test",
        ]
        domain_row = raw.copy()
        domain_row[2], domain_row[3] = "example.org", "domain"
        self.put_snapshot("threatfox", zip_csv(csv_bytes([raw, raw, domain_row])))
        for fmt in ("csv", "jsonl"):
            runs = {"scan": ["--engine", "scan"], "cold": ["--rebuild-index"], "warm": []}
            paths = {name: self.root / f"{name}.{fmt}" for name in runs}
            for name, options in runs.items():
                result = self.cli(
                    self.input, "--stable-output", "--output-format", fmt, "-o", paths[name], *options
                )
                self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(paths["scan"].read_bytes(), paths["cold"].read_bytes())
            self.assertEqual(paths["cold"].read_bytes(), paths["warm"].read_bytes())
            # Feeds with identical bytes share one index, so cold may also show HIT.
            cold, warm = (
                {i["status"] for i in self.manifest(f"{n}.manifest.json")["derived_indexes"].values()}
                for n in ("cold", "warm")
            )
            self.assertIn("BUILT", cold)
            self.assertEqual(warm, {"HIT"})
            scan, warm = (self.manifest(f"{n}.manifest.json")["sources"] for n in ("scan", "warm"))
            self.assertEqual(scan, warm)
        # Explicit values: agreement alone would miss a bug shared by both engines.
        row = self.rows("warm.csv")["192.0.2.10"]
        self.assertEqual(row["local_bgp_bgp4_prefix"], "192.0.2.0/24")
        self.assertEqual(row["local_bgp_bgp4_origins"], "64496|64497|64498")
        self.assertEqual(row["network_ip2asn_asn"], "64496|64498")
        self.assertEqual(row["feed_ipsum_list_count"], "9")
        self.assertEqual(row["local_threatfox_record_count"], "2")
        self.assertEqual(self.manifest("warm.manifest.json")["sources"]["local_threatfox"]["records"], 3)

    def test_random_ipv4_ipv6_overlapping_ranges(self):
        """Compare indexed/streaming range attribution against varied boundaries."""
        rng = random.Random(42)
        path = self.root / "ranges.tsv"
        targets, lines = [], []
        for cls in (ipaddress.IPv4Address, ipaddress.IPv6Address):
            start = int(cls("192.0.2.0" if cls is ipaddress.IPv4Address else "2001:db8::"))
            for i in range(120):
                lo = rng.randrange(0, 240)
                hi = min(255, lo + rng.randrange(0, 50))
                lines.append(f"{cls(start + lo)}\t{cls(start + hi)}\t{i + 1}\tZZ\tTest {i}")
            targets.extend(str(cls(start + i)) for i in range(256))
        path.write_text("\n".join(lines) + "\n")
        # Add a second batch and family boundary addresses.
        targets.extend(["0.0.0.0", "255.255.255.255", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"])
        store = cti.SnapshotIndex(self.cache)
        want, n = cti.context_matches(path, cti.PrefixIndex(targets), "ip2asn")
        got, count = store.match(path, "ip2asn", cti.sha(path), targets)
        self.assertEqual(want, got)
        self.assertEqual(n, count)

    def test_rebuild_and_corruption_fail_closed(self):
        """A broken index must not silently become a negative threat result."""
        self.put_snapshot("ipsum", b"192.0.2.10\t3\n")
        args = [self.input, "--auto-source", "ipsum", "--stable-output"]
        first = self.cli(*args)
        self.assertEqual(first.returncode, 0, first.stderr)
        before = (self.root / "ips.enriched.csv").read_bytes()
        db = next((self.cache / ("indexes-v" + cti.INDEX_REVISION)).glob("*.sqlite3"))
        db.write_bytes(b"not a database")
        failed = self.cli(*args)
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(before, (self.root / "ips.enriched.csv").read_bytes())
        repaired = self.cli(*args, "--rebuild-index")
        self.assertEqual(repaired.returncode, 0, repaired.stderr)
        self.assertEqual(before, (self.root / "ips.enriched.csv").read_bytes())
        scan = self.cli(*args, "--engine", "scan")
        self.assertEqual(scan.returncode, 0, scan.stderr)
        self.assertEqual(before, (self.root / "ips.enriched.csv").read_bytes())

    @unittest.skipUnless(Path("/dev/null").exists(), "Unix device fixture")
    def test_device_destination_rejected_before_work(self):
        """Atomic writing never attempts to replace a character device."""
        result = self.cli(self.input, "-o", "/dev/null")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("regular files", result.stderr)
        self.assertFalse((self.cache / ("indexes-v" + cti.INDEX_REVISION)).exists())

    def test_acquisition_with_mocked_download_and_no_credential(self):
        args = SimpleNamespace(
            cache_dir=self.cache,
            source_max_ages={},
            max_age_hours=24,
            offline=False,
            refresh=False,
            stale_if_error=False,
        )

        def fake_download(url, path, *args, **kwargs):
            """Return synthetic feed bytes; never open network sockets."""
            raw = b"192.0.2.10\n"
            path.write_bytes(raw)
            return len(raw)

        with patch.object(cti, "stream_download", side_effect=fake_download):
            _, metadata = cti.Cache(args).acquire("feodo", *cti.AUTO_SOURCES["feodo"])
            self.assertEqual(metadata["cache_status"], "DOWNLOADED")

        with patch.object(cti, "stream_download", side_effect=AssertionError("No egress")):
            _, metadata = cti.Cache(args).acquire("feodo", *cti.AUTO_SOURCES["feodo"])
            self.assertEqual(metadata["cache_status"], "HIT")
            with patch.dict(os.environ, {"ABUSECH_AUTH_KEY": ""}):
                with self.assertRaisesRegex(ValueError, "ABUSECH_AUTH_KEY"):
                    cti.Cache(args).acquire("threatfox", *cti.AUTO_SOURCES["threatfox"])

    def discover(self, day, responses):
        """Run CAIDA discovery against a folder -> listing/HTTP code map."""
        requested = []

        def fake_download(url, path, limit=None):
            """Serve a canned listing or raise the configured HTTP error."""
            requested.append(url)
            reply = next(v for k, v in responses.items() if url.endswith(k))
            if isinstance(reply, int):
                raise urllib.error.HTTPError(url, reply, "fixture", {}, None)
            path.write_text(reply)

        with patch.object(cti, "stream_download", side_effect=fake_download):
            return cti.discover_bgp(4, day, self.cache), requested

    def test_bgp_discovery_survives_missing_month_folder(self):
        """On day 1 CAIDA has no folder for the month; use the previous one."""
        name = "routeviews-rv2-20261231-1200.pfx2as.gz"
        day = datetime(2027, 1, 1).date()
        url, requested = self.discover(day, {"/2027/01/": 404, "/2026/12/": name})
        self.assertTrue(url.endswith("/2026/12/" + name))
        self.assertEqual(len(requested), 2)
        with self.assertRaisesRegex(ValueError, "four calendar days"):
            self.discover(day, {"/2027/01/": 404, "/2026/12/": 404})
        with self.assertRaises(urllib.error.HTTPError):
            self.discover(day, {"/2027/01/": 503, "/2026/12/": name})

    def test_ipv4_mapped_addresses_match_ipv4_sources(self):
        self.put_snapshot("ipsum", b"192.0.2.10\t3\n")
        feed = self.root / "mapped.txt"
        feed.write_text("::ffff:198.51.100.0/120\n")
        self.input.write_text("::ffff:192.0.2.10\n192.0.2.10\n::ffff:c633:6414\n2001:db8::42\n")
        for engine in ("sqlite", "scan"):
            result = self.cli(
                self.input, "--auto-source", "ipsum", "--engine", engine, "--feed", f"mapped={feed}"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            rows = self.rows()
            self.assertEqual(set(rows), {"192.0.2.10", "198.51.100.20", "2001:db8::42"})
            self.assertEqual(rows["192.0.2.10"]["matched_sources"], "feed_ipsum")
            self.assertEqual(rows["198.51.100.20"]["matched_sources"], "feed_mapped")
            summary = self.manifest()["summary"]
            self.assertEqual(summary["ipv4_mapped_rows"], 2)
            self.assertEqual(summary["duplicate_rows"], 1)

    def test_provider_count_collapses_lists_from_one_publisher(self):
        self.populate_all_sources()
        result = self.cli(self.input)
        self.assertEqual(result.returncode, 0, result.stderr)
        row = self.rows()["192.0.2.10"]
        # spamhaus, ipsum, abuse.ch, dshield, blocklist.de, cins, et
        self.assertEqual(row["matched_source_count"], "11")
        self.assertEqual(row["matched_provider_count"], "7")
        self.assertEqual(self.rows()["198.51.100.20"]["matched_provider_count"], "0")

    def test_publisher_date_formats(self):
        expected = datetime(2026, 12, 17, 2, 0, 4, tzinfo=timezone.utc)
        cases = [
            ("plain", "# abuse.ch\n# Last updated: 2026-12-17 02:00:04 UTC\n192.0.2.1\n"),
            ("threatfox", "# Last updated: 2026-12-17 02:00:04 UTC     #\n"),
            ("urlhaus", "####\n# Last updated: 2026-12-17 02:00:04 (UTC)                      #\n"),
            ("ipsum", "#\n# Last update: Thu, 17 Dec 2026 03:00:04 +0100\n192.0.2.1\t1\n"),
            ("dshield", "#    updated: 2026-12-17T02:00:04\n"),
            ("aws_ranges", '{"createDate": "2026-12-17-02-00-04"}'),
            (
                "spamhaus",
                '{"cidr":"192.0.2.0/24"}\n{"type":"metadata","timestamp":%d}\n' % expected.timestamp(),
            ),
        ]
        path = self.root / "feed.txt"
        for fmt, content in cases:
            with self.subTest(fmt):
                path.write_text(content)
                self.assertEqual(cti.publisher_date(path, fmt), expected)
        for content in ("192.0.2.1\n# Last updated: 2026-12-17\n", "# Last updated: soon\n"):
            path.write_text(content)
            self.assertIsNone(cti.publisher_date(path, "plain"))

    def test_frozen_publisher_is_flagged_despite_recent_download(self):
        old = b"# Last updated: 2020-03-04 14:28:39 UTC\n192.0.2.10\n"
        self.put_snapshot("feodo", old)
        self.put_snapshot("cins_army", b"192.0.2.10\n")
        selected = ["--auto-source", "feodo", "--auto-source", "cins_army"]
        result = self.cli(self.input, *selected)
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = self.manifest()
        self.assertEqual(manifest["sources"]["feed_feodo"]["freshness"], "FRESH")
        self.assertEqual(manifest["sources"]["feed_feodo"]["publisher_freshness"], "STALE")
        self.assertEqual(manifest["sources"]["feed_cins_army"]["publisher_freshness"], "UNKNOWN")
        self.assertEqual(manifest["summary"]["publisher_stale_sources"], ["feed_feodo"])
        self.assertIn("WARNING: feodo has not been updated by its publisher since 2020-03-04", result.stderr)
        # Flagging is informational: the match itself is still reported.
        self.assertIn("feed_feodo", self.rows()["192.0.2.10"]["matched_sources"])

    def test_caida_date_comes_from_the_snapshot_name(self):
        path = self.root / "bgp.gz"
        path.write_bytes(gzip.compress(b"192.0.2.0 24 64496\n"))
        record = {
            "format": "bgp",
            "fetched_utc": "2026-12-17T12:00:00+00:00",
            "snapshot_filename": "routeviews-rv2-20261216-1200.pfx2as.gz",
        }
        fresh = cti.publisher_freshness(path, record, 168)
        self.assertEqual(fresh["publisher_updated_utc"], "2026-12-16T12:00:00+00:00")
        self.assertEqual(fresh["publisher_freshness"], "FRESH")
        record["snapshot_filename"] = "routeviews-rv2-20250115-1200.pfx2as.gz"
        self.assertEqual(cti.publisher_freshness(path, record, 168)["publisher_freshness"], "STALE")
        pinned = cti.publisher_freshness(path, record, 168, pinned=True)
        self.assertEqual(pinned["publisher_freshness"], "PINNED_DATE")
        for name in (None, "other.gz", "routeviews-rv2-20269999-1200.pfx2as.gz"):
            self.assertIsNone(cti.snapshot_date(name))

    def test_other_family_is_not_applicable(self):
        self.populate_all_sources()
        for available in (True, False):
            if not available:
                for name in ("bgp4", "bgp6", "spamhaus4", "spamhaus6"):
                    (self.cache / f"{name}.json").unlink()
            result = self.cli(self.input)
            self.assertEqual(result.returncode, 0, result.stderr)
            v4, v6 = self.rows()["192.0.2.10"], self.rows()["2001:db8::42"]
            for label in ("feed_spamhaus", "local_bgp_bgp"):
                hit = "UNAVAILABLE" if not available else "MATCH" if "feed" in label else "OBSERVED"
                self.assertEqual(v4[f"{label}4_status"], hit)
                self.assertEqual(v6[f"{label}6_status"], hit)
                self.assertEqual(v4[f"{label}6_status"], "NOT_APPLICABLE")
                self.assertEqual(v6[f"{label}4_status"], "NOT_APPLICABLE")

    def test_digests_are_in_the_manifest_not_in_rows(self):
        self.populate_all_sources()
        result = self.cli(self.input)
        self.assertEqual(result.returncode, 0, result.stderr)
        row = self.rows()["192.0.2.10"]
        self.assertEqual([column for column in row if "sha256" in column], [])
        self.assertEqual(len(row), 116)
        for source in self.manifest()["sources"].values():
            self.assertRegex(source["sha256"], r"^[0-9a-f]{64}$")

    def test_block_rules_need_strong_fresh_evidence(self):
        got = self.decide(
            ["8.8.4.1", "8.8.4.2", "8.8.4.3", "8.8.4.4", "8.8.4.5", "8.8.4.6"],
            ipsum=b"8.8.4.1\t3\n8.8.4.2\t2\n",
            blocklist_de=b"8.8.4.3\n8.8.4.4\n",
            blocklist_de_ssh=b"8.8.4.3\n",
            cins_army=b"8.8.4.4\n",
            spamhaus4=b'{"cidr":"8.8.4.5/32","sblid":"SBL1","rir":"x"}\n',
        )
        self.assertEqual(got["8.8.4.1"], ("BLOCK_CANDIDATE", "IPSUM_LISTS:3", "INBOUND"))
        self.assertEqual(got["8.8.4.2"], ("REVIEW", "IPSUM_LISTS:2", "INBOUND"))
        # Two lists from one publisher are one opinion.
        self.assertEqual(got["8.8.4.3"], ("REVIEW", "PROVIDERS:1", "INBOUND"))
        self.assertEqual(got["8.8.4.4"], ("BLOCK_CANDIDATE", "PROVIDERS:2", "INBOUND"))
        self.assertEqual(got["8.8.4.5"], ("BLOCK_CANDIDATE", "SPAMHAUS_DROP|PROVIDERS:1", "INBOUND|OUTBOUND"))
        self.assertEqual(got["8.8.4.6"], ("NO_EVIDENCE", "", ""))

    def test_shared_and_protected_addresses_are_never_candidates(self):
        own = self.root / "own.txt"
        own.write_text("8.8.4.0/24\n")
        bad = ["10.0.0.1", "8.8.4.1", "66.249.64.5", "104.16.0.1", "52.84.0.1", "9.9.9.9"]
        got = self.decide(
            bad,
            "--never-block",
            f"own={own}",
            ipsum="".join(f"{ip}\t9\n" for ip in bad).encode(),
            cloudflare4=b"104.16.0.0/13\n",
            aws_ranges=b'{"prefixes": [{"ip_prefix": "52.84.0.0/15", "service": "CLOUDFRONT"}], "ipv6_prefixes": []}',
            aof_exposure=self.aof("9.9.9.9", "cdn"),
        )
        self.assertEqual({v[0] for v in got.values()}, {"DO_NOT_BLOCK"})
        for ip, reason in zip(
            bad, ["NON_GLOBAL_ADDRESS", "NEVER_BLOCK_LIST:own", "SEARCH_CRAWLER"] + ["SHARED_CDN"] * 3
        ):
            self.assertTrue(got[ip][1].startswith(reason), got[ip])
            self.assertIn("IPSUM_LISTS:9", got[ip][1])

    def test_context_alone_only_asks_for_review(self):
        got = self.decide(
            ["8.8.4.1", "8.8.4.2"],
            ipsum=b"9.9.9.9\t1\n",
            aof_exposure=self.aof("8.8.4.1"),
            tor_exit=b"8.8.4.2\n",
        )
        self.assertEqual(got["8.8.4.1"], ("REVIEW", "AOF_CONSOLE", ""))
        self.assertEqual(got["8.8.4.2"], ("REVIEW", "TOR_EXIT", ""))
        self.assertEqual(self.rows()["8.8.4.1"]["public_evidence_status"], "NO_MATCH_IN_ASSESSED_SOURCES")
        self.assertEqual(self.rows()["8.8.4.1"]["network_aof_exposure_tools"], "artex")

    def test_aof_sources_combine_into_one_class(self):
        ips = [f"8.8.4.{i}" for i in range(1, 8)]
        got = self.decide(
            ips,
            ipsum=b"9.9.9.9\t1\n",
            cins_army=b"8.8.4.6\n",
            aof_exposure=self.aof("8.8.4.1"),
            aof_shodan_cairn=self.shodan("8.8.4.1", "2026-12-20"),
            aof_shodan_artex=self.shodan("8.8.4.2"),
            aof_history=self.history("8.8.4.2", "8.8.4.3:8787"),
            aof_reported=self.reported("8.8.4.4/30"),
        )
        rows = self.rows()
        seen = {ip: (rows[ip]["aof_class"], rows[ip]["aof_tools"], rows[ip]["aof_last_seen"]) for ip in ips}
        self.assertEqual(seen["8.8.4.1"], ("CONSOLE_SEEN", "artex|cairn", "2026-12-20"))
        self.assertEqual(seen["8.8.4.2"], ("CONSOLE_SEEN", "artex", "2026-12-15"))
        self.assertEqual(seen["8.8.4.3"], ("CONSOLE_PAST", "artex", "2026-11-13"))
        self.assertEqual(seen["8.8.4.4"], ("REPORTED_IN_ATTACK", "artex|cairn", "2026-12-05"))
        self.assertEqual(got["8.8.4.2"], ("REVIEW", "AOF_CONSOLE", ""))
        self.assertEqual(got["8.8.4.3"], ("REVIEW", "AOF_CONSOLE_PAST", ""))
        # A report is one publisher: enough only together with another one.
        self.assertEqual(got["8.8.4.4"], ("REVIEW", "PROVIDERS:1|AOF_REPORTED", "INBOUND|OUTBOUND"))
        self.assertEqual(got["8.8.4.6"], ("BLOCK_CANDIDATE", "PROVIDERS:2|AOF_REPORTED", "INBOUND"))
        self.assertEqual(
            self.manifest()["summary"]["aof_class"],
            {"CONSOLE_SEEN": 2, "CONSOLE_PAST": 1, "REPORTED_IN_ATTACK": 4},
        )

    def test_weak_or_expired_aof_reports_are_not_evidence(self):
        guard = {"cins_army": b"8.8.4.1\n"}
        got = self.decide(["8.8.4.1"], aof_reported=self.reported("8.8.4.1", review_by="2026-01-01"), **guard)
        self.assertEqual(got["8.8.4.1"], ("REVIEW", "PROVIDERS:1|STALE_EVIDENCE|AOF_REPORTED", "INBOUND"))
        mixed = self.reported("9.9.9.9") + b"ipv4,8.8.4.1,low,console,a,s,u,2026-12-05,2099-01-01,artex\n"
        got = self.decide(["8.8.4.1"], aof_reported=mixed, **guard)
        self.assertEqual(got["8.8.4.1"], ("REVIEW", "PROVIDERS:1", "INBOUND"))

    def test_missing_guard_blocks_the_candidate_unless_allowed(self):
        got = self.decide(["8.8.4.1"], guards=False, ipsum=b"8.8.4.1\t9\n")
        self.assertEqual(got["8.8.4.1"][0], "REVIEW")
        self.assertIn("GUARD_NOT_CHECKED:cloudflare4", got["8.8.4.1"][1])
        got = self.decide(["8.8.4.1"], "--allow-unchecked-guards", guards=False, ipsum=b"8.8.4.1\t9\n")
        self.assertEqual(got["8.8.4.1"][0], "BLOCK_CANDIDATE")

    def test_old_evidence_does_not_support_blocking(self):
        old = b"# Last updated: 2020-03-04 14:28:39 UTC\n8.8.4.1\n"
        got = self.decide(["8.8.4.1"], feodo=old, cins_army=b"8.8.4.1\n")
        self.assertEqual(got["8.8.4.1"], ("REVIEW", "PROVIDERS:1|STALE_EVIDENCE", "INBOUND"))

    @staticmethod
    def threatfox(ip, days=2, confidence="75"):
        """Return a one-record ThreatFox export seen some days ago."""
        seen = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
        row = [
            seen,
            "1",
            f"{ip}:443",
            "ip:port",
            "botnet_cc",
            "x",
            "",
            "X",
            "",
            confidence,
            "0",
            "",
            "",
            "0",
            "t",
        ]
        return zip_csv(csv_bytes([row]))

    def test_malware_servers_are_outbound_candidates_on_their_own(self):
        for days, confidence, expected in (
            (2, "75", ("BLOCK_CANDIDATE", "MALWARE_SERVER:threatfox", "OUTBOUND")),
            (2, "50", ("REVIEW", "MALWARE_SERVER_WEAK:threatfox", "OUTBOUND")),
            (400, "100", ("REVIEW", "STALE_EVIDENCE", "")),
        ):
            got = self.decide(["8.8.4.2"], threatfox=self.threatfox("8.8.4.2", days, confidence))
            self.assertEqual(got["8.8.4.2"], expected)
        for status, expected in (("online", "BLOCK_CANDIDATE"), ("offline", "REVIEW")):
            seen = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            row = ["1", seen, "http://8.8.4.3/x", status, seen, "malware_download", "", "https://x/", "t"]
            got = self.decide(["8.8.4.3"], urlhaus=csv_bytes([row]), threatfox=self.threatfox("9.9.9.9"))
            self.assertEqual((got["8.8.4.3"][0], got["8.8.4.3"][2]), (expected, "OUTBOUND"))
        got = self.decide(["8.8.4.4"], feodo=b"8.8.4.4\n", threatfox=self.threatfox("9.9.9.9"))
        self.assertEqual(got["8.8.4.4"], ("BLOCK_CANDIDATE", "MALWARE_SERVER:feodo", "OUTBOUND"))

    def test_directions_do_not_add_up(self):
        """One attack report plus one malware-server report is not two opinions."""
        feeds = {"cins_army": b"8.8.4.2\n", "threatfox": self.threatfox("8.8.4.2", confidence="50")}
        got = self.decide(["8.8.4.2"], **feeds)["8.8.4.2"]
        self.assertEqual(got, ("REVIEW", "PROVIDERS:1|MALWARE_SERVER_WEAK:threatfox", "INBOUND|OUTBOUND"))
        out = self.root / "b.txt"
        feeds["threatfox"] = self.threatfox("8.8.4.2")
        got = self.decide(["8.8.4.2"], "--blocklist", out, **feeds)["8.8.4.2"]
        self.assertEqual((got[0], got[2]), ("BLOCK_CANDIDATE", "OUTBOUND"))
        self.assertNotIn("8.8.4.2", out.read_text())

    def test_special_addresses_are_protected(self):
        special = [
            "224.0.0.1",
            "240.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "64:ff9b::a00:1",
            "ff02::1",
            "::1",
        ]
        got = self.decide(special, ipsum="".join(f"{ip}\t9\n" for ip in special).encode())
        self.assertEqual({v[0] for v in got.values()}, {"DO_NOT_BLOCK"})

    def test_old_cache_is_explained_and_closed_pipe_is_quiet(self):
        self.put_snapshot("ipsum", b"8.8.4.1\t9\n", age_hours=72)
        base = ("--auto-source", "ipsum", "--allow-unchecked-guards")
        result = self.cli("8.8.4.1", *base)
        self.assertRegex(result.stdout, r"block_reasons +STALE_EVIDENCE")
        self.assertIn("1 sources come from an old cache", result.stderr)
        self.input.write_text("".join(f"8.8.{a}.{b}\n" for a in range(40) for b in range(250)))
        command = [sys.executable, str(SCRIPT), str(self.input), "--cache-dir", str(self.cache), "--offline"]
        process = subprocess.Popen(
            [*command, *base, "--output-format", "table"], stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        process.stdout.readline()
        process.stdout.close()
        errors = process.stderr.read().decode()
        process.stderr.close()
        self.assertEqual(process.wait(), 0, errors)
        self.assertNotIn("Broken pipe", errors)

    def test_blocklist_files_by_direction_and_format(self):
        ips = ["8.8.4.1", "8.8.4.2", "8.8.4.3", "2606:4700:1::1"]
        feeds = {
            "ipsum": b"8.8.4.1\t5\n8.8.4.3\t1\n",
            "spamhaus6": b'{"cidr":"2606:4700:1::/48","sblid":"S","rir":"x"}\n',
        }
        c2 = self.root / "c2.txt"
        c2.write_text("8.8.4.2\n")
        out = self.root / "block.txt"
        self.decide(ips, "--blocklist", out, **feeds)
        lines = out.read_text().splitlines()
        self.assertEqual([x for x in lines if not x.startswith("#")], ["8.8.4.1", "2606:4700:1::1"])
        self.assertIn("expires_utc", "\n".join(lines))
        self.assertEqual(self.manifest()["blocklist"]["sha256"], cti.sha(out))
        self.decide(ips, "--blocklist", out, "--blocklist-direction", "outbound", **feeds)
        self.assertEqual([x for x in out.read_text().splitlines() if x[0] != "#"], ["2606:4700:1::1"])
        self.decide(ips, "--blocklist", out, "--blocklist-format", "aws-waf", **feeds)
        data = json.loads(out.read_text())
        self.assertEqual(data["IPV4"], {"IPAddressVersion": "IPV4", "Addresses": ["8.8.4.1/32"]})
        self.assertEqual(data["IPV6"]["Addresses"], ["2606:4700:1::1/128"])
        for bad in (["--blocklist", self.input], ["--blocklist", "-"]):
            self.assertNotEqual(self.cli(self.input, "--auto-source", "ipsum", *bad).returncode, 0)

    def test_addresses_on_the_command_line_print_readable_results(self):
        self.put_snapshot("ipsum", b"8.8.4.1\t9\n")
        self.put_snapshot("ip2asn", gzip.compress(b"8.8.4.0\t8.8.4.255\t64496\tZZ\tEvil\x1b[31m AS\n"))
        sources = ("--auto-source", "ipsum", "--auto-source", "ip2asn", "--allow-unchecked-guards")
        one = self.cli("8.8.4.1", *sources)
        self.assertEqual(one.returncode, 0, one.stderr)
        self.assertRegex(one.stdout, r"block_suggestion +BLOCK_CANDIDATE")
        self.assertRegex(one.stdout, r"feed_ipsum_list_count +9")
        self.assertNotIn("is_private", one.stdout)
        # Feed text must not be able to drive the terminal.
        self.assertNotIn("\x1b", one.stdout)
        many = self.cli("8.8.4.1", "8.8.4.2", *sources)
        lines = many.stdout.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0].split(), ["IP", "SUGGESTION", "REASONS", "CC", "ASN", "NETWORK"])
        self.assertIn("2 IPs: 1 BLOCK_CANDIDATE, 1 NO_EVIDENCE", many.stderr)
        self.assertEqual(sorted(x.name for x in self.root.iterdir()), ["cache", "ips.txt"])
        mixed = self.cli("8.8.4.1", "ips.txt", *sources)
        self.assertIn("not an address: ips.txt", mixed.stderr)

    def test_only_and_columns_filter_output_but_not_the_decision(self):
        self.put_snapshot("ipsum", b"8.8.4.1\t9\n8.8.4.2\t1\n")
        self.input.write_text("8.8.4.1\n8.8.4.2\n8.8.4.3\n")
        base = (self.input, "--auto-source", "ipsum", "--allow-unchecked-guards")
        result = self.cli(
            *base, "--only", "REVIEW", "--columns", "block_s*,feed_ipsum_*", "--blocklist", "b.txt"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        rows = self.rows()
        self.assertEqual(list(rows), ["8.8.4.2"])
        self.assertEqual(
            list(rows["8.8.4.2"]),
            [
                "ip",
                "block_suggestion",
                "feed_ipsum_list_count",
                "feed_ipsum_matched_prefixes",
                "feed_ipsum_status",
            ],
        )
        self.assertIn("8.8.4.1", (self.root / "b.txt").read_text())
        self.assertEqual(self.manifest()["summary"]["unique_ips"], 3)
        self.assertEqual(self.manifest()["summary"]["output_rows"], 1)
        # Filtering a list down to one row must not change the table layout.
        table = self.cli(*base, "--only", "REVIEW", "--output-format", "table").stdout.splitlines()
        self.assertEqual([x.split()[0] for x in table], ["IP", "8.8.4.2"])
        # No row left: still a valid file with its header.
        self.assertEqual(self.cli(*base, "--only", "DO_NOT_BLOCK").returncode, 0)
        self.assertEqual(self.rows(), {})
        wrong = self.cli(*base, "--columns", "nope")
        self.assertIn("no column matches 'nope'", wrong.stderr)

    def test_replay_repeats_the_decision_and_refuses_a_blocklist(self):
        self.decide(
            ["8.8.4.1"],
            "--stable-output",
            "-o",
            self.input.with_suffix(".enriched.csv"),
            ipsum=b"8.8.4.1\t9\n",
        )
        first = (self.root / "ips.enriched.csv").read_bytes()
        replay = ["--replay-manifest", "ips.enriched.manifest.json"]
        # A month later the original evidence must not turn stale in the replay.
        result = self.cli(self.input, *replay, "--stable-output", "--max-age-hours", "0", "-o", "again.csv")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(first, (self.root / "again.csv").read_bytes())
        self.assertNotEqual(
            self.cli(self.input, *replay, "--blocklist", "b.txt", "-o", "c.csv").returncode, 0
        )

    def test_own_evidence_is_named(self):
        own = self.root / "soc.txt"
        own.write_text("8.8.4.1\n8.8.4.2\n")
        got = self.decide(["8.8.4.1", "8.8.4.2"], "--report", f"soc={own}", cins_army=b"8.8.4.2\n")
        self.assertEqual(got["8.8.4.1"], ("REVIEW", "LOCAL_REPORT:soc", "INBOUND|OUTBOUND"))
        self.assertEqual(got["8.8.4.2"], ("BLOCK_CANDIDATE", "PROVIDERS:1|LOCAL_REPORT:soc", "INBOUND"))
        got = self.decide(
            ["8.8.4.1"], "--feed", f"soc={own}", "--block-min-providers", "1", cins_army=b"9.9.9.9\n"
        )
        self.assertEqual(got["8.8.4.1"], ("BLOCK_CANDIDATE", "LOCAL_REPORT:soc", "INBOUND|OUTBOUND"))

    def test_summary_lists_only_shared_networks(self):
        self.put_snapshot("ipsum", b"8.8.4.1\t9\n")
        self.put_snapshot(
            "ip2asn",
            gzip.compress(b"8.8.4.0\t8.8.4.255\t64496\tZZ\tShared\n9.9.9.0\t9.9.9.255\t64497\tZZ\tAlone\n"),
        )
        result = self.cli(
            "8.8.4.1", "8.8.4.2", "9.9.9.9", "--auto-source", "ipsum", "--auto-source", "ip2asn"
        )
        self.assertIn("Network: AS64496 Shared, 2 IPs", result.stderr)
        self.assertNotIn("Alone", result.stderr)


class DownloadTests(unittest.TestCase):
    """Cut transfers must resume or fail with a message that says what happened."""

    def setUp(self):
        self.path = Path(tempfile.mkdtemp()) / "f"
        self.addCleanup(shutil.rmtree, self.path.parent)

    def serve(self, *replies):
        """Patch the opener with canned (status, headers, body, cut_after) replies."""
        requests = []

        class Response(io.BytesIO):
            def __init__(self, status, headers, body, cut):
                super().__init__(body[:cut] if cut is not None else body)
                self.status, self.headers, self.cut = status, headers, cut

            def read(self, n=-1):
                chunk = super().read(n)
                if not chunk and self.cut is not None:
                    raise http.client.IncompleteRead(b"")
                return chunk

        def fake_open(request, timeout):
            requests.append(request.get_header("Range"))
            return Response(*replies[len(requests) - 1])

        patcher = patch.object(cti.OPENER, "open", side_effect=fake_open)
        patcher.start()
        self.addCleanup(patcher.stop)
        return requests

    def test_cut_transfer_resumes_with_range(self):
        body = bytes(range(256)) * 4000
        cut = 600_000
        requests = self.serve(
            (200, {"Content-Length": str(len(body))}, body, cut),
            (206, {"Content-Length": str(len(body) - cut)}, body[cut:], None),
        )
        self.assertEqual(cti.stream_download("https://x/f", self.path), len(body))
        self.assertEqual(self.path.read_bytes(), body)
        self.assertEqual(requests, [None, f"bytes={cut}-"])

    def test_server_without_ranges_restarts_from_zero(self):
        body = b"x" * 1000
        self.serve(
            (200, {"Content-Length": "1000"}, body, 400), (200, {"Content-Length": "1000"}, body, None)
        )
        self.assertEqual(cti.stream_download("https://x/f", self.path), 1000)
        self.assertEqual(self.path.read_bytes(), body)

    def test_repeated_cuts_explain_the_failure(self):
        body = b"x" * 2_000_000
        self.serve(*[(200, {"Content-Length": "2000000"}, body, 500_000)] * 3)
        with self.assertRaisesRegex(ValueError, r"connection closed after 0\.5 of 2\.0 MB, 3 attempts"):
            cti.stream_download("https://x/f", self.path)

    def test_failure_messages_never_show_the_key(self):
        cache = cti.Cache.__new__(cti.Cache)
        cache.key = "s3cr+t/key"
        message = cache.describe(OSError("GET https://a/s3cr%2Bt%2Fkey/x failed, key s3cr+t/key"))
        self.assertNotIn("s3cr", message)
        self.assertTrue(message.startswith("OSError: "))
        error = urllib.error.HTTPError("https://a/s3cr+t/key", 401, "Unauthorized", {}, None)
        self.assertEqual(cache.describe(error), "HTTP 401: HTTP Error 401: Unauthorized")


if __name__ == "__main__":
    unittest.main()
