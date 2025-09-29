#!/usr/bin/env python3

import json
import os
import sqlite3
import tempfile
import unittest

SEARCH_VULNS_PATH = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
import sys

sys.path.insert(1, SEARCH_VULNS_PATH)

from modules.mitre import search_vulns_mitre  # noqa: E402
from vulnerability import MatchReason  # noqa: E402


MITRE_TABLE_SQL = {
    "mitre": """
        CREATE TABLE mitre (
            cve_id TEXT PRIMARY KEY,
            description TEXT,
            description_lang TEXT,
            severity TEXT,
            published TEXT,
            last_modified TEXT,
            cvss_version TEXT,
            base_score REAL,
            cvss_vector TEXT,
            assigner TEXT,
            raw_record TEXT
        );
    """,
    "mitre_reference": """
        CREATE TABLE mitre_reference (
            cve_id TEXT NOT NULL,
            url TEXT NOT NULL,
            name TEXT,
            tags TEXT,
            PRIMARY KEY (cve_id, url)
        );
    """,
    "mitre_cpe": """
        CREATE TABLE mitre_cpe (
            cve_id TEXT NOT NULL,
            cpe TEXT NOT NULL,
            default_status TEXT,
            version TEXT,
            status TEXT,
            less_than TEXT,
            less_than_or_equal TEXT,
            greater_than TEXT,
            greater_than_or_equal TEXT,
            version_type TEXT,
            PRIMARY KEY (
                cve_id,
                cpe,
                version,
                status,
                less_than,
                less_than_or_equal,
                greater_than,
                greater_than_or_equal,
                version_type
            )
        );
    """,
}


class TestMitreSearchModule(unittest.TestCase):
    def setUp(self):
        self.temp_db = tempfile.NamedTemporaryFile(suffix=".db3", delete=False)
        self.conn = sqlite3.connect(self.temp_db.name)
        self.cursor = self.conn.cursor()
        for ddl in MITRE_TABLE_SQL.values():
            self.cursor.execute(ddl)
        self.conn.commit()

        self.sample_cve_id = "CVE-2025-9999"
        self._insert_sample_rows()

    def tearDown(self):
        self.cursor.close()
        self.conn.close()
        try:
            os.remove(self.temp_db.name)
        except OSError:
            pass

    def _insert_sample_rows(self):
        self.cursor.execute(
            "INSERT INTO mitre VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                self.sample_cve_id,
                "Sample vulnerability description.",
                "en",
                "HIGH",
                "2025-01-01 00:00:00",
                "2025-01-02 00:00:00",
                "3.1",
                9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "SampleAssigner",
                json.dumps({"source": "mitre"}),
            ),
        )
        self.cursor.execute(
            "INSERT INTO mitre_reference VALUES (?, ?, ?, ?)",
            (
                self.sample_cve_id,
                "https://example.com/advisory",
                "Vendor Advisory",
                json.dumps(["vendor-advisory"]),
            ),
        )
        self.cursor.execute(
            "INSERT INTO mitre_cpe VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                self.sample_cve_id,
                "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                "unknown",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
            ),
        )
        self.conn.commit()

    def test_search_vulns_by_cpe(self):
        product_ids = {"cpe": ["cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"]}
        vulns = search_vulns_mitre.search_vulns(
            "vendor product 1.0",
            product_ids,
            self.conn.cursor(),
            {},
            {},
        )
        self.assertIn(self.sample_cve_id, vulns)
        vuln = vulns[self.sample_cve_id]
        self.assertEqual(vuln.match_sources, ["mitre"])
        acceptable_reasons = [MatchReason.GENERAL_PRODUCT_OK, MatchReason.VERSION_IN_RANGE]
        self.assertIn(vuln.match_reason, acceptable_reasons)
        self.assertIn("references", vuln.misc["mitre"])
        self.assertEqual(
            vuln.misc["mitre"]["references"][0]["url"], "https://example.com/advisory"
        )

    def test_search_vulns_by_cve_id(self):
        vulns = search_vulns_mitre.search_vulns(
            "",
            {},
            self.conn.cursor(),
            {},
            {"mitre_cve_ids": [self.sample_cve_id]},
        )
        self.assertIn(self.sample_cve_id, vulns)
        vuln = vulns[self.sample_cve_id]
        self.assertEqual(vuln.match_reason, MatchReason.VULN_ID)
        self.assertEqual(vuln.aliases[self.sample_cve_id], f"https://cve.org/CVERecord?id={self.sample_cve_id}")


if __name__ == "__main__":
    unittest.main()
