"""MITRE CVE integration module."""

from __future__ import annotations

import json
import logging
import re
from typing import Dict, Iterable, List, Optional, Tuple

from modules.mitre.build import full_update, install, update

from cpe_version import CPEVersion

from vulnerability import MatchReason, Vulnerability

LOGGER = logging.getLogger(__name__)
MATCH_CVE_IDS_RE = re.compile(r"(CVE-[0-9]{4}-[0-9]{4,19})")


def preprocess_query(
    query: str,
    product_ids: Dict[str, List[str]],
    vuln_db_cursor,
    product_db_cursor,
    config: dict,
) -> Tuple[str, Dict[str, List[str]]]:
    """Extract CVE identifiers mentioned in the query for direct lookup."""

    mitre_cve_ids = MATCH_CVE_IDS_RE.findall(query or "")
    normalized_query = query
    for cve_id in mitre_cve_ids:
        normalized_query = normalized_query.replace(cve_id, "")
    extra_params = {"mitre_cve_ids": list(dict.fromkeys(mitre_cve_ids))}
    return normalized_query.strip(), extra_params


def search_vulns(
    query: str,
    product_ids: Dict[str, List[str]],
    vuln_db_cursor,
    config: dict,
    extra_params: dict,
) -> Dict[str, Vulnerability]:
    """Search MITRE CVE data via CPE matches or direct CVE identifiers."""

    if vuln_db_cursor is None:
        LOGGER.warning("MITRE search invoked without a database cursor")
        return {}

    matched_cve_ids: Dict[str, MatchReason] = {}

    # 1) Try to map provided CPEs to MITRE CVEs using the mitre_cpe table.
    cpe_ids = product_ids.get("cpe", []) if product_ids else []
    for cpe in cpe_ids:
        for cve_id, reason in _match_cves_for_cpe(vuln_db_cursor, cpe):
            previous = matched_cve_ids.get(cve_id, MatchReason.N_A)
            if reason > previous:
                matched_cve_ids[cve_id] = reason

    # 2) Add CVE identifiers explicitly referenced in the query.
    for cve_id in extra_params.get("mitre_cve_ids", []) or []:
        matched_cve_ids.setdefault(cve_id, MatchReason.VULN_ID)

    if not matched_cve_ids:
        return {}

    # 3) Retrieve detailed information for all matched CVEs and build Vulnerability objects.
    vulns: Dict[str, Vulnerability] = {}
    for cve_id, match_reason in matched_cve_ids.items():
        vuln = _build_vulnerability(vuln_db_cursor, cve_id, match_reason)
        if not vuln:
            continue
        if cve_id in vulns:
            vulns[cve_id].merge_with_vulnerability(vuln)
        else:
            vulns[cve_id] = vuln

    return vulns


def add_extra_vuln_info(
    vulns: Dict[str, Vulnerability],
    vuln_db_cursor,
    config: dict,
    extra_params: dict,
) -> None:
    """Currently unused; MITRE data already contains references in ``misc``."""

    del config, extra_params  # unused for now
    if not vulns:
        return
    LOGGER.debug("MITRE module processed %d vulnerabilities", len(vulns))


def postprocess_results(
    results: dict,
    query: str,
    vuln_db_cursor,
    product_db_cursor,
    config: dict,
    extra_params: dict,
) -> None:
    """No additional result post-processing required for MITRE."""

    del query, vuln_db_cursor, product_db_cursor, config, extra_params


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _match_cves_for_cpe(
    cursor,
    query_cpe: str,
) -> Iterable[Tuple[str, MatchReason]]:
    """Yield CVE identifiers matching ``query_cpe`` using MITRE applicability data."""

    try:
        query_parts = query_cpe.split(":")
    except AttributeError:
        return []

    if len(query_parts) < 6:
        return []

    base_prefix = ":".join(query_parts[:5]) + ":"
    cursor.execute(
        """
        SELECT cve_id, cpe, default_status, version, status, less_than, less_than_or_equal,
               greater_than, greater_than_or_equal, version_type
        FROM mitre_cpe
        WHERE cpe LIKE ?
        """,
        (base_prefix + "%",),
    )

    matches: List[Tuple[str, MatchReason]] = []
    for row in cursor.fetchall() or []:
        cve_id, stored_cpe = row[0], row[1]
        if not stored_cpe:
            continue
        if not _cpe_strings_match(query_cpe, stored_cpe):
            continue

        reason = _determine_match_reason(query_parts, row)
        if reason != MatchReason.N_A:
            matches.append((cve_id, reason))

    return matches


def _cpe_strings_match(query_cpe: str, stored_cpe: str) -> bool:
    query_parts = query_cpe.split(":")
    stored_parts = stored_cpe.split(":")

    if len(query_parts) < 6 or len(stored_parts) < 6:
        return False

    # vendor/product/application part must match exactly.
    if query_parts[:5] != stored_parts[:5]:
        return False

    # Treat wildcard or absent version as a match.
    query_version = query_parts[5]
    stored_version = stored_parts[5]
    if stored_version not in ("*", "-") and query_version not in ("*", "-"):
        if _safe_cpe_version(query_version) != _safe_cpe_version(stored_version):
            return False

    # After the version field, require either equality or a wildcard in the stored CPE.
    for q_field, s_field in zip(query_parts[6:], stored_parts[6:]):
        if s_field in ("*", "-"):
            continue
        if q_field != s_field:
            return False

    return True


def _determine_match_reason(query_parts: List[str], row: Tuple) -> MatchReason:
    """Derive a match reason based on version constraints from MITRE data."""

    version_field = query_parts[5] if len(query_parts) > 5 else "*"
    version = _safe_cpe_version(version_field)

    less_than = row[5] or ""
    less_than_equal = row[6] or ""
    greater_than = row[7] or ""
    greater_than_equal = row[8] or ""
    explicit_version = row[3] or ""

    if version_field in ("*", "-") or not version:
        return MatchReason.GENERAL_PRODUCT_OK

    if explicit_version:
        if _safe_cpe_version(explicit_version) == version:
            return MatchReason.PRODUCT_MATCH
        return MatchReason.N_A

    in_upper_bound = True
    if less_than:
        lt_version = _safe_cpe_version(less_than)
        in_upper_bound = bool(lt_version and version < lt_version)
    elif less_than_equal:
        lte_version = _safe_cpe_version(less_than_equal)
        in_upper_bound = bool(lte_version and version <= lte_version)

    in_lower_bound = True
    if greater_than:
        gt_version = _safe_cpe_version(greater_than)
        in_lower_bound = bool(gt_version and version > gt_version)
    elif greater_than_equal:
        gte_version = _safe_cpe_version(greater_than_equal)
        in_lower_bound = bool(gte_version and version >= gte_version)

    if in_upper_bound and in_lower_bound:
        return MatchReason.VERSION_IN_RANGE

    return MatchReason.N_A


def _build_vulnerability(
    cursor,
    cve_id: str,
    match_reason: MatchReason,
) -> Optional[Vulnerability]:
    cursor.execute(
        """
        SELECT description, description_lang, severity, published, last_modified,
               cvss_version, base_score, cvss_vector, assigner, raw_record
        FROM mitre
        WHERE cve_id = ?
        """,
        (cve_id,),
    )
    row = cursor.fetchone()
    if not row:
        return None

    (
        description,
        description_lang,
        severity,
        published,
        last_modified,
        cvss_version,
        base_score,
        cvss_vector,
        assigner,
        raw_record,
    ) = row

    cvss_str = "-1.0"
    if base_score is not None and base_score != "":
        cvss_str = str(float(base_score))

    aliases = {cve_id: f"https://cve.org/CVERecord?id={cve_id}"}
    mitre_metadata = {
        "description_lang": description_lang or "",
        "severity": severity or "",
        "assigner": assigner or "",
        "raw_record": raw_record,
        "references": _fetch_references(cursor, cve_id),
    }

    vuln = Vulnerability(
        cve_id,
        match_reason,
        match_sources=["mitre"],
        description=description or "",
        published=str(published or ""),
        modified=str(last_modified or ""),
        cvss_ver=str(cvss_version or ""),
        cvss=cvss_str,
        cvss_vec=cvss_vector or "",
        aliases=aliases,
        tracked_by=["mitre"],
    mitre=mitre_metadata,
    )

    return vuln


def _fetch_references(cursor, cve_id: str) -> List[Dict[str, str]]:
    cursor.execute(
        """
        SELECT url, name, tags
        FROM mitre_reference
        WHERE cve_id = ?
        ORDER BY url
        """,
        (cve_id,),
    )
    references = []
    for url, name, tags_json in cursor.fetchall() or []:
        try:
            tags = json.loads(tags_json) if tags_json else []
        except json.JSONDecodeError:
            tags = []
        references.append({"url": url, "name": name or "", "tags": tags})
    return references


def _safe_cpe_version(value: str) -> Optional[CPEVersion]:
    if value in (None, "", "*", "-"):
        return None
    try:
        version = CPEVersion(value)
        if not version:
            return None
        return version
    except Exception:  # pragma: no cover - defensive
        return None
