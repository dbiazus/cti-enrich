"""Offline tests using documentation-range IPs and synthetic source snapshots."""

import csv
import gzip
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import random
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch
import zipfile


SCRIPT = Path(__file__).resolve().parents[1] / "cti_enrich.py"
REFERENCE = SCRIPT.parent / "reference" / "cti_enrich_v2.py"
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
            "fetched_utc": (
                datetime.now(timezone.utc) - timedelta(hours=age_hours)
            ).isoformat(),
        }
        (self.cache / f"{name}.json").write_text(
            json.dumps(record), encoding="utf-8"
        )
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
            json.dumps({
                "prefixes": [{
                    "ip_prefix": "192.0.2.0/24",
                    "region": "fixture",
                    "service": "AMAZON",
                    "network_border_group": "fixture",
                }],
                "ipv6_prefixes": [],
            }).encode("utf-8"),
        )
        self.put_snapshot(
            "threatfox",
            zip_csv(csv_bytes([[
                "2026-01-01", "1", "192.0.2.10:123", "ip:port",
                "botnet_cc", "unknown", "", "Fixture", "2026-01-02",
                "75", "False", "https://example.org/", "fixture", "False",
                "test",
            ]])),
        )
        self.put_snapshot(
            "urlhaus",
            csv_bytes([[
                "1", "2026-01-01", "http://192.0.2.10/example",
                "offline", "2026-01-02", "malware_download", "fixture",
                "https://example.org/", "test",
            ]]),
        )
        self.put_snapshot(
            "bgp4", gzip.compress(b"192.0.2.0 24 64496\n198.51.100.0 24 64498\n")
        )
        self.put_snapshot("bgp6", gzip.compress(b"2001:db8:: 32 64497\n"))

    def cli(self, *args, **kwargs):
        """Invoke the command offline with an isolated cache directory."""
        env = dict(os.environ)
        env.pop("ABUSECH_AUTH_KEY", None)
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--cache-dir", str(self.cache),
             "--offline", *map(str, args)],
            cwd=self.root, env=env, capture_output=True, text=True,
            timeout=30, **kwargs,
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
        self.assertEqual(manifest["summary"]["available_threat_sources"], 12)
        self.assertEqual(len(manifest["sources"]) - 1, 16)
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
            self.input, "--stable-output", "--replay-manifest",
            "first.manifest.json", "-o", "replay.csv",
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
            self.input, "--auto-source", "feodo", "--strict-downloads",
            "-o", "strict.csv",
        )
        self.assertNotEqual(failure.returncode, 0)
        self.assertFalse((self.root / "strict.csv").exists())

    def test_local_only_and_stdin_jsonl(self):
        feed = self.root / "local.txt"
        feed.write_text("192.0.2.0/24\n", encoding="utf-8")
        result = self.cli(
            "-", "--no-auto", "--feed", f"fixture={feed}",
            "--output-format", "jsonl", "-o", "-",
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
            list(index.matching_range(ipaddress.ip_address("2001:db8::42"),
                                      ipaddress.ip_address("2001:db8::42"))),
            ["2001:db8::42"],
        )

    def test_v2_byte_equivalence_and_warm_index(self):
        """All adapters must reproduce the frozen v2 CSV and JSONL bytes."""
        self.populate_all_sources()
        # More-specific and equal route prefixes; default routes ignored.
        self.put_snapshot("bgp4", gzip.compress(
            b"0.0.0.0 0 64490\n192.0.0.0 16 64491\n"
            b"192.0.2.0 24 64496\n192.0.2.0 24 64497_64498\n"
            b"198.51.100.0 24 64498\n"
        ))
        self.put_snapshot("ip2asn", gzip.compress(
            b"192.0.2.3\t192.0.2.16\t64496\tZZ\tFixture AS\n"
            b"192.0.2.10\t192.0.2.11\t64498\tZZ\tOverlap\n"
            b"2001:db8::1\t2001:db8::fffe\t64497\tZZ\tFixture AS6\n"
        ))
        self.put_snapshot("ipsum", b"192.0.2.10\t3\n192.0.2.10\t9\n")
        raw = [
            "2026-01-01", "1", "192.0.2.10:123", "ip:port",
            "botnet_cc", "unknown", "", "Fixture", "2026-01-02",
            "75", "False", "https://example.org/", "fixture", "False", "test",
        ]
        domain_row = raw.copy()
        domain_row[2], domain_row[3] = "example.org", "domain"
        self.put_snapshot("threatfox", zip_csv(csv_bytes([raw, raw, domain_row])))
        for fmt in ("csv", "jsonl"):
            old, new, warm = [self.root / f"{name}.{fmt}" for name in ("old", "new", "warm")]
            previous = subprocess.run(
                [sys.executable, str(REFERENCE), "--offline", "--cache-dir", str(self.cache),
                 str(self.input), "--stable-output", "--output-format", fmt, "-o", str(old)],
                cwd=self.root, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(previous.returncode, 0, previous.stderr)
            current = self.cli(self.input, "--stable-output", "--output-format", fmt, "-o", new)
            self.assertEqual(current.returncode, 0, current.stderr)
            self.assertEqual(old.read_bytes(), new.read_bytes())
            again = self.cli(self.input, "--stable-output", "--output-format", fmt, "-o", warm)
            self.assertEqual(again.returncode, 0, again.stderr)
            self.assertEqual(new.read_bytes(), warm.read_bytes())
            indexes = self.manifest(warm.with_suffix(".manifest.json").name)["derived_indexes"]
            self.assertTrue(indexes)
            self.assertEqual({i["status"] for i in indexes.values()}, {"HIT"})
            old_sources = self.manifest(old.with_suffix(".manifest.json").name)["sources"]
            new_sources = self.manifest(new.with_suffix(".manifest.json").name)["sources"]
            for source in old_sources:
                for key in ("sha256", "records", "matched"):
                    self.assertEqual(old_sources[source].get(key), new_sources[source].get(key))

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
                lines.append(f"{cls(start+lo)}\t{cls(start+hi)}\t{i+1}\tZZ\tTest {i}")
            targets.extend(str(cls(start+i)) for i in range(256))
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
            cache_dir=self.cache, source_max_ages={}, max_age_hours=24,
            offline=False, refresh=False, stale_if_error=False,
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


if __name__ == "__main__":
    unittest.main()
