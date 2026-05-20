"""Unit tests for harvester.py. Run with: python3 -m unittest test_harvester.py"""

import csv
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

import harvester

FIXTURES = Path(__file__).parent / "fixtures"


class ParseTests(unittest.TestCase):
    def test_critical_advisory_fields(self):
        adv = harvester.parse_advisory(FIXTURES / "GHSA-crit.json", root=FIXTURES)
        assert adv is not None
        self.assertEqual(adv.ghsa_id, "GHSA-fake-crit-0001")
        self.assertEqual(adv.severity, "critical")
        self.assertEqual(adv.cve_ids, ("CVE-2024-99999",))
        self.assertEqual(adv.cwe_ids, ("CWE-94",))
        self.assertEqual(adv.packages, ("npm:example-lib",))
        self.assertEqual(adv.cvss_score, "9.8")
        self.assertIn("CVSS:3.1", adv.cvss_vector)

    def test_low_advisory_handles_empty_fields(self):
        adv = harvester.parse_advisory(FIXTURES / "GHSA-low.json", root=FIXTURES)
        assert adv is not None
        self.assertEqual(adv.severity, "low")
        self.assertEqual(adv.cve_ids, ())
        self.assertEqual(adv.cvss_score, "")
        self.assertEqual(adv.cvss_vector, "")

    def test_high_advisory_multiple_aliases_and_packages(self):
        adv = harvester.parse_advisory(FIXTURES / "GHSA-high.json", root=FIXTURES)
        assert adv is not None
        self.assertEqual(adv.severity, "high")
        self.assertEqual(adv.cve_ids, ("CVE-2022-00001", "CVE-2022-00002"))
        self.assertEqual(len(adv.packages), 2)

    def test_non_ghsa_file_returns_none(self):
        tmp = FIXTURES / "_tmp.json"
        try:
            tmp.write_text(json.dumps({"id": "OTHER-1"}), encoding="utf-8")
            self.assertIsNone(harvester.parse_advisory(tmp, root=FIXTURES))
        finally:
            tmp.unlink()

    def test_malformed_json_returns_none(self):
        tmp = FIXTURES / "_malformed.json"
        try:
            tmp.write_text("not json{", encoding="utf-8")
            self.assertIsNone(harvester.parse_advisory(tmp, root=FIXTURES))
        finally:
            tmp.unlink()

    def test_iter_advisories_finds_all_fixtures(self):
        ids = {a.ghsa_id for a in harvester.iter_advisories(FIXTURES)}
        self.assertEqual(
            ids,
            {
                "GHSA-fake-crit-0001",
                "GHSA-fake-low-0002",
                "GHSA-fake-high-0003",
                "GHSA-fake-mod-0004",
            },
        )


class KevTests(unittest.TestCase):
    def test_load_kev_cves_from_fixture(self):
        cves = harvester.load_kev_cves(FIXTURES / "kev.json")
        self.assertEqual(cves, {"CVE-2024-99999", "CVE-2020-00000"})

    def test_extract_kev_cves_skips_entries_without_id(self):
        cves = harvester._extract_kev_cves(
            {"vulnerabilities": [{"cveID": "CVE-1"}, {"product": "x"}]}
        )
        self.assertEqual(cves, {"CVE-1"})


class EndToEndTests(unittest.TestCase):
    def test_zip_and_csv_outputs(self):
        with tempfile.TemporaryDirectory() as out:
            out_dir = Path(out)
            kev_cves = harvester.load_kev_cves(FIXTURES / "kev.json")
            counts = harvester.write_outputs(
                harvester.iter_advisories(FIXTURES),
                source_root=FIXTURES,
                output_dir=out_dir,
                kev_cves=kev_cves,
            )

            self.assertEqual(counts, {"low": 1, "moderate": 1, "high": 1, "critical": 1, "unknown": 0})

            for sev in ("low", "moderate", "high", "critical"):
                self.assertTrue((out_dir / f"advisories-{sev}.zip").is_file())

            with zipfile.ZipFile(out_dir / "advisories-critical.zip") as zf:
                self.assertEqual(zf.namelist(), ["GHSA-crit.json"])
                payload = json.loads(zf.read("GHSA-crit.json"))
                self.assertEqual(payload["id"], "GHSA-fake-crit-0001")

            with (out_dir / "advisories.csv").open(encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            by_id = {r["ghsa_id"]: r for r in rows}
            self.assertEqual(len(rows), 4)
            self.assertEqual(by_id["GHSA-fake-crit-0001"]["kev"], "1")
            self.assertEqual(by_id["GHSA-fake-low-0002"]["kev"], "")
            self.assertEqual(by_id["GHSA-fake-high-0003"]["cve_ids"], "CVE-2022-00001;CVE-2022-00002")


if __name__ == "__main__":
    unittest.main()
