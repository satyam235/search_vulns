#!/usr/bin/env python3

import os
import sys
import unittest

SEARCH_VULNS_PATH = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(1, SEARCH_VULNS_PATH)
import search_vulns  # noqa: E402


class TestDefaultConfiguration(unittest.TestCase):
    def test_default_modules_include_all_sources(self):
        config = search_vulns._load_config()
        modules = config.get("MODULES", {})

        expected_modules = {
            "cpe_search.search_vulns_cpe_search",
            "nvd.search_vulns_nvd",
            "vulncheck.search_vulns_nvdpp",
            "mitre.search_vulns_mitre",
            "exploit_db.search_vulns_edb",
            "poc_in_github.search_vulns_poc_in_github",
            "ghsa.search_vulns_ghsa",
            "msf_exploits.search_vulns_msf_exploits",
            "epss.search_vulns_epss",
            "end_of_life_date.search_vulns_eold",
            "linux_distro_backpatches.debian.search_vulns_debian",
        }

        self.assertTrue(expected_modules.issubset(set(modules.keys())))

    def test_module_preferences_cover_primary_vuln_sources(self):
        config = search_vulns._load_config()
        preference = config.get("MODULES_DATA_PREFERENCE", [])
        for module_id in (
            "mitre.search_vulns_mitre",
            "nvd.search_vulns_nvd",
            "vulncheck.search_vulns_nvdpp",
        ):
            with self.subTest(module_id=module_id):
                self.assertIn(module_id, preference)

    def test_full_update_runs_every_module(self):
        config = search_vulns._load_config()
        expected_update_modules = {
            "cpe_search.search_vulns_cpe_search",
            "nvd.search_vulns_nvd",
            "vulncheck.search_vulns_nvdpp",
            "mitre.search_vulns_mitre",
            "exploit_db.search_vulns_edb",
            "poc_in_github.search_vulns_poc_in_github",
            "ghsa.search_vulns_ghsa",
            "msf_exploits.search_vulns_msf_exploits",
            "epss.search_vulns_epss",
            "end_of_life_date.search_vulns_eold",
            "linux_distro_backpatches.debian.search_vulns_debian",
        }

        full_update_modules = set(config.get("FULL_UPDATE_MODULES", []))
        self.assertTrue(expected_update_modules.issubset(full_update_modules))


if __name__ == "__main__":
    unittest.main()
