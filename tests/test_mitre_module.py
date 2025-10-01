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
from modules.mitre.build import (  # type: ignore  # noqa: E402
    _make_product_slug,
    refresh_products_from_vulndb,
)
from search_vulns import check_and_try_sv_rerun_with_created_cpes  # noqa: E402
from vulnerability import MatchReason, Vulnerability  # noqa: E402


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
    "mitre_product_vuln": """
        CREATE TABLE mitre_product_vuln (
            product_slug TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            vendor TEXT,
            product TEXT,
            normalized_vendor TEXT,
            normalized_product TEXT,
            normalized_vendor_product TEXT,
            default_status TEXT,
            status TEXT,
            version TEXT,
            version_type TEXT,
            less_than TEXT,
            less_than_or_equal TEXT,
            greater_than TEXT,
            greater_than_or_equal TEXT,
            raw_version_entry TEXT,
            PRIMARY KEY (
                product_slug,
                cve_id,
                status,
                version,
                version_type,
                less_than,
                less_than_or_equal,
                greater_than,
                greater_than_or_equal
            )
        );
    """,
}

PRODUCT_TABLE_SQL = {
    "mitre_products": """
        CREATE TABLE mitre_products (
            product_slug TEXT PRIMARY KEY,
            vendor TEXT,
            product TEXT,
            normalized_vendor TEXT,
            normalized_product TEXT,
            normalized_vendor_product TEXT
        );
    """,
    "mitre_product_affects": """
        CREATE TABLE mitre_product_affects (
            product_slug TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            vendor TEXT,
            product TEXT,
            normalized_vendor TEXT,
            normalized_product TEXT,
            normalized_vendor_product TEXT,
            default_status TEXT,
            status TEXT,
            version TEXT,
            version_type TEXT,
            less_than TEXT,
            less_than_or_equal TEXT,
            greater_than TEXT,
            greater_than_or_equal TEXT,
            raw_version_entry TEXT,
            PRIMARY KEY (
                product_slug,
                cve_id,
                status,
                version,
                version_type,
                less_than,
                less_than_or_equal,
                greater_than,
                greater_than_or_equal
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

        self.temp_product_db = tempfile.NamedTemporaryFile(suffix=".db3", delete=False)
        self.product_conn = sqlite3.connect(self.temp_product_db.name)
        self.product_cursor = self.product_conn.cursor()
        for ddl in PRODUCT_TABLE_SQL.values():
            self.product_cursor.execute(ddl)
        self.product_conn.commit()

        self.sample_cve_id = "CVE-2025-9999"
        self._insert_sample_rows()

    def tearDown(self):
        self.cursor.close()
        self.conn.close()
        self.product_cursor.close()
        self.product_conn.close()
        try:
            os.remove(self.temp_db.name)
        except OSError:
            pass
        try:
            os.remove(self.temp_product_db.name)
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
                "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*",
                "affected",
                "1.0",
                "affected",
                "",
                "",
                "",
                "",
                "",
            ),
        )

        vendor = "Vimesoft Information Technologies and Software Inc."
        product = "Vimesoft Corporate Messaging Platform"
        slug = _make_product_slug(vendor, product)
        self.sample_vendor = vendor
        self.sample_product = product
        self.sample_product_slug = slug
        normalized_vendor = search_vulns_mitre._normalize_text(vendor)  # type: ignore[attr-defined]
        normalized_product = search_vulns_mitre._normalize_text(product)  # type: ignore[attr-defined]
        normalized_combined = search_vulns_mitre._normalize_text(f"{vendor} {product}")  # type: ignore[attr-defined]
        self.cursor.execute(
            "INSERT INTO mitre_product_vuln VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                slug,
                self.sample_cve_id,
                vendor,
                product,
                normalized_vendor,
                normalized_product,
                normalized_combined,
                "affected",
                "affected",
                "",
                "",
                "",
                "",
                "",
                "",
                json.dumps({"status": "affected"}),
            ),
        )
        self.conn.commit()

        self.product_cursor.execute(
            "INSERT INTO mitre_products VALUES (?, ?, ?, ?, ?, ?)",
            (
                slug,
                vendor,
                product,
                normalized_vendor,
                normalized_product,
                normalized_combined,
            ),
        )
        self.product_cursor.execute(
            "INSERT INTO mitre_product_affects VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                slug,
                self.sample_cve_id,
                vendor,
                product,
                normalized_vendor,
                normalized_product,
                normalized_combined,
                "affected",
                "affected",
                "",
                "",
                "",
                "",
                "",
                "",
                json.dumps({"status": "affected"}),
            ),
        )
        self.product_conn.commit()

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
        self.assertEqual(vuln.match_reason, MatchReason.PRODUCT_MATCH)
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

    def test_search_product_ids_returns_slug(self):
        product_ids, potentials = search_vulns_mitre.search_product_ids(
            self.sample_product,
            self.product_conn.cursor(),
            {},
            False,
            {},
            {},
        )
        self.assertIn("mitre_product", product_ids)
        self.assertIn(self.sample_product_slug, product_ids["mitre_product"])
        self.assertIn((self.sample_product_slug, 1.0), potentials.get("mitre_product", []))

    def test_search_vulns_by_product_query(self):
        normalized_query, extra_params = search_vulns_mitre.preprocess_query(
            self.sample_product,
            {},
            self.conn.cursor(),
            self.product_conn.cursor(),
            {},
        )

        product_ids, _ = search_vulns_mitre.search_product_ids(
            normalized_query,
            self.product_conn.cursor(),
            {},
            False,
            {},
            {},
        )
        vulns = search_vulns_mitre.search_vulns(
            normalized_query,
            product_ids,
            self.conn.cursor(),
            {},
            extra_params,
        )
        self.assertIn(self.sample_cve_id, vulns)
        self.assertEqual(
            vulns[self.sample_cve_id].match_reason,
            MatchReason.GENERAL_PRODUCT_UNCERTAIN,
        )
        self.assertIn(
            self.sample_product_slug,
            extra_params.get("mitre_product_slugs", []),
        )

        # Ensure fallback lookup works when no product IDs are provided explicitly.
        vulns_fallback = search_vulns_mitre.search_vulns(
            normalized_query,
            {},
            self.conn.cursor(),
            {},
            extra_params,
        )
        self.assertIn(self.sample_cve_id, vulns_fallback)
        self.assertEqual(
            vulns_fallback[self.sample_cve_id].match_reason,
            MatchReason.GENERAL_PRODUCT_UNCERTAIN,
        )

    def test_general_matches_are_filtered_out(self):
        general_cve = "CVE-2025-4242"
        vendor = "ExampleCorp"
        product = "GeneralWidget"
        slug = _make_product_slug(vendor, product)
        normalized_vendor = search_vulns_mitre._normalize_text(vendor)  # type: ignore[attr-defined]
        normalized_product = search_vulns_mitre._normalize_text(product)  # type: ignore[attr-defined]
        normalized_combined = search_vulns_mitre._normalize_text(f"{vendor} {product}")  # type: ignore[attr-defined]

        self.cursor.execute(
            "INSERT INTO mitre VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                general_cve,
                "General product description.",
                "en",
                "MEDIUM",
                "2025-02-01 00:00:00",
                "2025-02-02 00:00:00",
                "3.1",
                5.5,
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L",
                "GeneralAssigner",
                json.dumps({"source": "mitre"}),
            ),
        )
        self.cursor.execute(
            "INSERT INTO mitre_product_vuln VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                slug,
                general_cve,
                vendor,
                product,
                normalized_vendor,
                normalized_product,
                normalized_combined,
                "affected",
                "affected",
                "",
                "",
                "",
                "",
                "",
                "",
                json.dumps({"status": "unknown"}),
            ),
        )
        self.conn.commit()

        self.product_cursor.execute(
            "INSERT INTO mitre_products VALUES (?, ?, ?, ?, ?, ?)",
            (
                slug,
                vendor,
                product,
                normalized_vendor,
                normalized_product,
                normalized_combined,
            ),
        )
        self.product_conn.commit()

        product_ids, _ = search_vulns_mitre.search_product_ids(
            f"{vendor} {product}",
            self.product_conn.cursor(),
            {},
            False,
            {},
            {},
        )
        self.assertIn(slug, product_ids.get("mitre_product", []))

        vulns = search_vulns_mitre.search_vulns(
            f"{vendor} {product}",
            product_ids,
            self.conn.cursor(),
            {},
            {},
        )

        self.assertIn(general_cve, vulns)
        self.assertEqual(
            vulns[general_cve].match_reason,
            MatchReason.GENERAL_PRODUCT_UNCERTAIN,
        )

    def test_refresh_products_from_vulndb(self):
        self.product_cursor.execute("DELETE FROM mitre_products")
        self.product_cursor.execute("DELETE FROM mitre_product_affects")
        self.product_conn.commit()

        product_config = {"TYPE": "sqlite", "NAME": self.temp_product_db.name}
        vulndb_config = {"TYPE": "sqlite", "NAME": self.temp_db.name}

        product_total, affect_total = refresh_products_from_vulndb(
            product_config,
            vulndb_config,
            batch_size=2,
        )

        with sqlite3.connect(self.temp_product_db.name) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT product_slug, vendor, product FROM mitre_products")
            products = cursor.fetchall()
            cursor.execute("SELECT product_slug, cve_id FROM mitre_product_affects")
            affects = cursor.fetchall()

        self.assertEqual(product_total, 1)
        self.assertEqual(affect_total, 1)
        self.assertEqual(len(products), 1)
        self.assertEqual(len(affects), 1)

    def test_version_filtered_results(self):
        vendor = "Google"
        product = "Chrome"
        slug = _make_product_slug(vendor, product)
        normalized_vendor = search_vulns_mitre._normalize_text(vendor)  # type: ignore[attr-defined]
        normalized_product = search_vulns_mitre._normalize_text(product)  # type: ignore[attr-defined]
        normalized_combined = search_vulns_mitre._normalize_text(f"{vendor} {product}")  # type: ignore[attr-defined]

        old_cve = "CVE-2017-5032"
        new_cve = "CVE-2025-10585"

        for cve_id in (old_cve, new_cve):
            self.cursor.execute(
                "INSERT OR REPLACE INTO mitre VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    cve_id,
                    f"{cve_id} description",
                    "en",
                    "HIGH",
                    "2025-01-01T00:00:00",
                    "2025-01-02T00:00:00",
                    "3.1",
                    7.5,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "ChromeAssigner",
                    json.dumps({"source": "mitre"}),
                ),
            )
            self.cursor.execute(
                "INSERT OR REPLACE INTO mitre_reference VALUES (?, ?, ?, ?)",
                (
                    cve_id,
                    f"https://example.com/{cve_id}",
                    "Advisory",
                    json.dumps(["vendor-advisory"]),
                ),
            )

        affect_entries = [
            (old_cve, "60.0.0.0"),
            (new_cve, "140.0.7339.185"),
        ]

        mitre_rows = [
            (
                slug,
                cve_id,
                vendor,
                product,
                normalized_vendor,
                normalized_product,
                normalized_combined,
                "affected",
                "affected",
                version,
                "custom",
                version,
                "",
                "",
                "",
                json.dumps({"version": version, "status": "affected", "lessThan": version}),
            )
            for cve_id, version in affect_entries
        ]

        self.cursor.executemany(
            "INSERT INTO mitre_product_vuln VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            mitre_rows,
        )
        self.conn.commit()

        stored_rows = list(
            self.conn.execute(
                "SELECT cve_id, version, less_than FROM mitre_product_vuln WHERE product_slug = ?",
                (slug,),
            )
        )
        self.assertCountEqual(
            stored_rows,
            [
                (old_cve, "60.0.0.0", "60.0.0.0"),
                (new_cve, "140.0.7339.185", "140.0.7339.185"),
            ],
        )

        self.product_cursor.execute(
            "INSERT OR REPLACE INTO mitre_products VALUES (?, ?, ?, ?, ?, ?)",
            (
                slug,
                vendor,
                product,
                normalized_vendor,
                normalized_product,
                normalized_combined,
            ),
        )
        product_rows = [
            (
                slug,
                cve_id,
                vendor,
                product,
                normalized_vendor,
                normalized_product,
                normalized_combined,
                "affected",
                "affected",
                version,
                "custom",
                version,
                "",
                "",
                "",
                json.dumps({"version": version, "status": "affected", "lessThan": version}),
            )
            for cve_id, version in affect_entries
        ]

        self.product_cursor.executemany(
            "INSERT INTO mitre_product_affects VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            product_rows,
        )
        self.product_conn.commit()

        query = "google chrome 140.0.7339.80"
        normalized_query, extra_params = search_vulns_mitre.preprocess_query(
            query,
            {},
            self.conn.cursor(),
            self.product_conn.cursor(),
            {},
        )

        self.assertEqual(extra_params.get("mitre_query_version"), "140.0.7339.80")

        product_ids, _ = search_vulns_mitre.search_product_ids(
            query,
            self.product_conn.cursor(),
            {},
            False,
            {},
            extra_params,
        )

        self.assertIn("mitre_product", product_ids)
        self.assertIn(slug, product_ids["mitre_product"])

        helper_rows = list(
            self.conn.execute(
                "SELECT cve_id, default_status, status, version, version_type, less_than, less_than_or_equal, greater_than, greater_than_or_equal FROM mitre_product_vuln WHERE product_slug = ?",
                (slug,),
            )
        )
        self.assertEqual(len(helper_rows), 2)

        query_version_obj = search_vulns_mitre._safe_cpe_version(extra_params["mitre_query_version"])
        helper_matches = list(
            search_vulns_mitre._match_cves_for_product(  # type: ignore[attr-defined]
                self.conn.cursor(),
                slug,
                query_version_obj,
            )
        )

        version_match_results = [
            search_vulns_mitre._version_entry_matches(  # type: ignore[attr-defined]
                query_version_obj,
                row[1],
                row[2],
                row[3],
                row[4],
                row[5],
                row[6],
                row[7],
                row[8],
            )
            for row in helper_rows
        ]

        self.assertTrue(any(version_match_results))
        helper_cve_ids = [match[0] for match in helper_matches]
        self.assertIn(new_cve, helper_cve_ids)
        self.assertNotIn(old_cve, helper_cve_ids)

        vulns = search_vulns_mitre.search_vulns(
            query,
            product_ids,
            self.conn.cursor(),
            {},
            extra_params,
        )

        self.assertIn(new_cve, vulns)
        self.assertNotIn(old_cve, vulns)
        self.assertEqual(vulns[new_cve].match_reason, MatchReason.VERSION_IN_RANGE)

    def test_postprocess_filters_unaffected_cves(self):
        vendor = "Microsoft"
        product = "SharePoint Server 2019"
        slug = _make_product_slug(vendor, product)
        normalized_vendor = search_vulns_mitre._normalize_text(vendor)  # type: ignore[attr-defined]
        normalized_product = search_vulns_mitre._normalize_text(product)  # type: ignore[attr-defined]
        normalized_combined = search_vulns_mitre._normalize_text(f"{vendor} {product}")  # type: ignore[attr-defined]

        cve_id = "CVE-2022-41122"
        less_than_version = "16.0.5361.1002"

        self.cursor.execute(
            "INSERT INTO mitre VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                cve_id,
                "SharePoint vulnerability description.",
                "en",
                "HIGH",
                "2022-10-11 00:00:00",
                "2022-10-12 00:00:00",
                "3.1",
                8.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
                "Microsoft",
                json.dumps({"source": "mitre"}),
            ),
        )
        self.cursor.execute(
            "INSERT INTO mitre_product_vuln VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                slug,
                cve_id,
                vendor,
                product,
                normalized_vendor,
                normalized_product,
                normalized_combined,
                "affected",
                "affected",
                "",
                "",
                less_than_version,
                "",
                "",
                "",
                json.dumps({"lessThan": less_than_version, "status": "affected"}),
            ),
        )
        self.conn.commit()

        vuln_entry = Vulnerability(cve_id, MatchReason.GENERAL_PRODUCT_OK, ["nvd"])
        results = {
            "product_ids": {"mitre_product": [slug]},
            "vulns": {cve_id: vuln_entry},
            "pot_product_ids": {},
        }
        extra_params = {
            "mitre_query_version": "16.0.10337.12109",
            "mitre_product_slugs": [slug],
        }

        search_vulns_mitre.postprocess_results(
            results,
            "Microsoft SharePoint Server 2019 16.0.10337.12109",
            self.conn.cursor(),
            self.product_conn.cursor(),
            {},
            extra_params,
        )

        self.assertNotIn(cve_id, results["vulns"])

    def test_postprocess_filters_without_recorded_slug(self):
        vendor = "Contoso"
        product = "Widget Pro"
        slug = _make_product_slug(vendor, product)
        normalized_vendor = search_vulns_mitre._normalize_text(vendor)  # type: ignore[attr-defined]
        normalized_product = search_vulns_mitre._normalize_text(product)  # type: ignore[attr-defined]
        normalized_combined = search_vulns_mitre._normalize_text(f"{vendor} {product}")  # type: ignore[attr-defined]

        cve_id = "CVE-2030-12345"
        less_than_version = "3.2.0"

        self.cursor.execute(
            "INSERT INTO mitre VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                cve_id,
                "Widget vulnerability description.",
                "en",
                "HIGH",
                "2030-01-01 00:00:00",
                "2030-01-02 00:00:00",
                "3.1",
                8.0,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                vendor,
                json.dumps({"source": "mitre"}),
            ),
        )
        self.cursor.execute(
            "INSERT INTO mitre_product_vuln VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                slug,
                cve_id,
                vendor,
                product,
                normalized_vendor,
                normalized_product,
                normalized_combined,
                "affected",
                "affected",
                "",
                "",
                less_than_version,
                "",
                "",
                "",
                json.dumps({"lessThan": less_than_version, "status": "affected"}),
            ),
        )
        self.conn.commit()

        vuln_entry = Vulnerability(cve_id, MatchReason.GENERAL_PRODUCT_OK, ["nvd"])
        results = {
            "product_ids": {},
            "vulns": {cve_id: vuln_entry},
            "pot_product_ids": {},
        }
        query_text = "Contoso Widget Pro 4.0"
        extra_params = {
            "mitre_query_version": "4.0",
            "normalized_query": search_vulns_mitre._normalize_text(query_text),  # type: ignore[attr-defined]
        }

        search_vulns_mitre.postprocess_results(
            results,
            query_text,
            self.conn.cursor(),
            self.product_conn.cursor(),
            {},
            extra_params,
        )

        self.assertNotIn(cve_id, results["vulns"])

    def test_check_and_try_without_cpe_ids(self):
        sv_result = {
            "vulns": {},
            "product_ids": {"mitre_product": [self.sample_product_slug]},
            "pot_product_ids": {},
        }

        is_good_result, rerun_result = check_and_try_sv_rerun_with_created_cpes(
            self.sample_product,
            sv_result,
            ignore_general_product_vulns=False,
            include_single_version_vulns=False,
            include_patched=False,
            use_created_product_ids=False,
            config={"MODULES": {}},
        )

        self.assertTrue(is_good_result)
        self.assertIs(rerun_result, sv_result)

if __name__ == "__main__":
    unittest.main()
