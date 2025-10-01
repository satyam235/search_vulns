"""MITRE CVE integration module."""

from __future__ import annotations

import json
import logging
import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

from modules.mitre.build import (
    MITRE_PRODUCT_VULN_TABLE,
    PRODUCTS_TABLE,
    full_update,
    install,
    update,
)

from cpe_version import CPEVersion

from vulnerability import MatchReason, Vulnerability

LOGGER = logging.getLogger(__name__)
MATCH_CVE_IDS_RE = re.compile(r"(CVE-[0-9]{4}-[0-9]{4,19})")
NORMALIZE_RE = re.compile(r"[^a-z0-9]+")
DEFAULT_PRODUCT_RESULT_LIMIT = 25
VERSION_TOKEN_RE = re.compile(r"\d+(?:[\._-]\d+)+")
VERSION_NUMBER_RE = re.compile(r"\d+(?:[\._-]\d+)+|\d+")
AFFECTED_STATUS_MARKERS = {"affected", "known_affected", "new", "fixed", "in_progress"}
UNAFFECTED_STATUS_MARKERS = {"unaffected", "not_affected", "unknown", "not-applicable", "not_applicable"}
GENERAL_MATCH_REASONS = (
    MatchReason.GENERAL_PRODUCT_OK,
    MatchReason.GENERAL_PRODUCT_UNCERTAIN,
)


def _normalize_version_token(token: str) -> Optional[str]:
    if not token:
        return None
    normalized = token.replace("_", ".").replace("-", ".")
    normalized = re.sub(r"\.\.+", ".", normalized)
    normalized = normalized.strip().strip(".")
    return normalized or None


def _extract_version_candidates(value: str) -> List[str]:
    if not value:
        return []
    return VERSION_TOKEN_RE.findall(value)


def _normalize_text(value: str) -> str:
    if not value:
        return ""
    normalized = NORMALIZE_RE.sub(" ", value.lower())
    return " ".join(normalized.split())


def _build_like_pattern(tokens: Iterable[str]) -> Optional[str]:
    filtered_tokens = [token for token in tokens if token]
    if not filtered_tokens:
        return None
    return "%" + "%".join(filtered_tokens) + "%"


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
    stripped_query = normalized_query.strip()

    version_token = None
    versionless_query = stripped_query
    version_candidates = _extract_version_candidates(stripped_query)
    if version_candidates:
        version_token = max(
            version_candidates,
            key=lambda candidate: (candidate.count(".") + candidate.count("_") + candidate.count("-"), len(candidate)),
        )
        versionless_query = versionless_query.replace(version_token, " ", 1)

    normalized_version = _normalize_version_token(version_token) if version_token else None

    extra_params = {
        "mitre_cve_ids": list(dict.fromkeys(mitre_cve_ids)),
        "normalized_query": _normalize_text(versionless_query),
    }
    if normalized_version:
        extra_params["mitre_query_version"] = normalized_version

    return stripped_query, extra_params


def search_product_ids(
    query: str,
    product_db_cursor,
    current_product_ids: Dict[str, List[str]],
    is_product_id_query: bool,
    config: dict,
    extra_params: dict,
) -> Tuple[Dict[str, List[str]], Dict[str, List[Tuple[str, float]]]]:
    del extra_params  # unused for now

    if is_product_id_query:
        return {"mitre_product": []}, {"mitre_product": []}

    query = (query or "").strip()
    if not query:
        return {"mitre_product": []}, {"mitre_product": []}

    if current_product_ids.get("mitre_product"):
        return {}, {}

    if product_db_cursor is None:
        LOGGER.debug("MITRE product search skipped: no product DB cursor available")
        return {"mitre_product": []}, {"mitre_product": []}

    normalized_query = _normalize_text(query)
    if not normalized_query:
        return {"mitre_product": []}, {"mitre_product": []}

    limit = int(
        config.get("MAX_PRODUCT_RESULTS", DEFAULT_PRODUCT_RESULT_LIMIT)
        or DEFAULT_PRODUCT_RESULT_LIMIT
    )

    tokens = [token for token in normalized_query.split() if token]

    search_patterns: List[str] = []
    base_pattern = _build_like_pattern(tokens)
    if base_pattern:
        search_patterns.append(base_pattern)

    tokens_without_digits = [token for token in tokens if not any(char.isdigit() for char in token)]
    if tokens_without_digits and tokens_without_digits != tokens:
        no_digit_pattern = _build_like_pattern(tokens_without_digits)
        if no_digit_pattern:
            search_patterns.append(no_digit_pattern)

    if not search_patterns:
        return {"mitre_product": []}, {"mitre_product": []}

    rows: List[Tuple] = []
    for pattern in search_patterns:
        product_db_cursor.execute(
            f"""
            SELECT product_slug, vendor, product
            FROM {PRODUCTS_TABLE}
            WHERE normalized_vendor_product LIKE ?
            ORDER BY LENGTH(product) ASC
            LIMIT ?
            """,
            (pattern, limit),
        )

        rows = product_db_cursor.fetchall() or []
        if rows:
            break

    if not rows:
        return {"mitre_product": []}, {"mitre_product": []}

    matches = [row[0] for row in rows]
    potentials = [(row[0], 1.0) for row in rows]
    return {"mitre_product": matches}, {"mitre_product": potentials}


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

    query_version = None
    query_version_str = (extra_params or {}).get("mitre_query_version")
    if query_version_str:
        query_version = _safe_cpe_version(query_version_str)

    product_slugs: List[str] = []
    if product_ids and product_ids.get("mitre_product"):
        product_slugs.extend(product_ids.get("mitre_product", []))

    fallback_slugs: List[str] = []
    if not product_slugs:
        fallback_slugs = _lookup_products_for_query(
            vuln_db_cursor,
            extra_params.get("normalized_query", ""),
            config,
        )
        product_slugs.extend(fallback_slugs)

    if product_ids is not None:
        mitre_product_ids = product_ids.setdefault("mitre_product", [])
        for slug in product_slugs:
            if slug not in mitre_product_ids:
                mitre_product_ids.append(slug)

    if product_slugs:
        recorded_slugs = extra_params.setdefault("mitre_product_slugs", [])
        for slug in product_slugs:
            if slug not in recorded_slugs:
                recorded_slugs.append(slug)

    for slug in product_slugs:
        for cve_id, reason in _match_cves_for_product(vuln_db_cursor, slug, query_version):
            previous = matched_cve_ids.get(cve_id, MatchReason.N_A)
            if reason > previous:
                matched_cve_ids[cve_id] = reason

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

    if matched_cve_ids:
        filtered_matches = {
            cve_id: reason
            for cve_id, reason in matched_cve_ids.items()
            if reason not in GENERAL_MATCH_REASONS
        }
        if filtered_matches:
            matched_cve_ids = filtered_matches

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
    del query, product_db_cursor, config  # unused

    if not vuln_db_cursor or not extra_params:
        return

    query_version_str = extra_params.get("mitre_query_version")
    if not query_version_str:
        return

    query_version = _safe_cpe_version(query_version_str)
    if not query_version:
        return

    product_slugs: List[str] = []
    product_slugs.extend(extra_params.get("mitre_product_slugs", []))
    mitre_product_ids = (results.get("product_ids") or {}).get("mitre_product", [])
    for slug in mitre_product_ids:
        if slug not in product_slugs:
            product_slugs.append(slug)

    remove_cve_ids: Set[str] = set()

    for slug in product_slugs:
        vuln_db_cursor.execute(
            f"SELECT cve_id FROM {MITRE_PRODUCT_VULN_TABLE} WHERE product_slug = ?",
            (slug,),
        )
        candidate_rows = vuln_db_cursor.fetchall() or []
        candidate_ids = {row[0] for row in candidate_rows if row and row[0]}
        if not candidate_ids:
            continue

        allowed_ids = {
            cve_id
            for cve_id, _ in _match_cves_for_product(vuln_db_cursor, slug, query_version)
        }
        remove_cve_ids.update(candidate_ids - allowed_ids)

    vulns = results.get("vulns") or {}
    if not vulns:
        return

    normalized_query = (extra_params.get("normalized_query") or "").strip()
    normalized_query_tokens = normalized_query.split() if normalized_query else []

    if normalized_query:
        for cve_id in list(vulns.keys()):
            if cve_id in remove_cve_ids:
                continue

            vuln = vulns[cve_id]
            if vuln.match_reason == MatchReason.VULN_ID:
                continue

            vuln_db_cursor.execute(
                f"""
                SELECT product_slug,
                       normalized_vendor_product,
                       default_status,
                       status,
                       version,
                       version_type,
                       less_than,
                       less_than_or_equal,
                       greater_than,
                       greater_than_or_equal
                FROM {MITRE_PRODUCT_VULN_TABLE}
                WHERE cve_id = ?
                """,
                (cve_id,),
            )
            rows = vuln_db_cursor.fetchall() or []
            if not rows:
                continue

            relevant_rows = []
            normalized_query_token_set = set(normalized_query_tokens)
            for row in rows:
                normalized_vendor_product = row[1] or ""
                if not normalized_vendor_product:
                    continue
                if normalized_vendor_product in normalized_query:
                    relevant_rows.append(row)
                    continue
                row_tokens = normalized_vendor_product.split()
                if not row_tokens or not normalized_query_token_set:
                    continue
                overlap_count = len(set(row_tokens) & normalized_query_token_set)
                required_overlap = min(2, len(set(row_tokens)))
                if overlap_count >= required_overlap:
                    relevant_rows.append(row)

            if not relevant_rows:
                continue

            if any(
                _version_entry_matches(
                    query_version,
                    row[2],
                    row[3],
                    row[4],
                    row[5],
                    row[6],
                    row[7],
                    row[8],
                    row[9],
                )
                for row in relevant_rows
            ):
                continue

            remove_cve_ids.add(cve_id)

    if remove_cve_ids:
        for cve_id in list(vulns.keys()):
            vuln = vulns[cve_id]
            if cve_id in remove_cve_ids and vuln.match_reason != MatchReason.VULN_ID:
                del vulns[cve_id]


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


def _lookup_products_for_query(cursor, normalized_query: str, config: dict) -> List[str]:
    if cursor is None or not normalized_query:
        return []

    tokens = normalized_query.split()
    if not tokens:
        return []

    like_pattern = "%" + "%".join(tokens) + "%"
    limit_cfg = config.get("MAX_PRODUCT_RESULTS", DEFAULT_PRODUCT_RESULT_LIMIT) if config else DEFAULT_PRODUCT_RESULT_LIMIT
    try:
        limit = int(limit_cfg)
    except (TypeError, ValueError):
        limit = DEFAULT_PRODUCT_RESULT_LIMIT

    cursor.execute(
        f"""
        SELECT DISTINCT product_slug
        FROM {MITRE_PRODUCT_VULN_TABLE}
        WHERE normalized_vendor_product LIKE ?
        ORDER BY product_slug
        LIMIT ?
        """,
        (like_pattern, limit),
    )

    return [row[0] for row in (cursor.fetchall() or [])]


def _match_cves_for_product(
    cursor,
    product_slug: str,
    query_version: Optional[CPEVersion],
) -> Iterable[Tuple[str, MatchReason]]:
    if cursor is None or not product_slug:
        return []

    cursor.execute(
        f"""
        SELECT cve_id,
               default_status,
               status,
               version,
               version_type,
               less_than,
               less_than_or_equal,
               greater_than,
               greater_than_or_equal
        FROM {MITRE_PRODUCT_VULN_TABLE}
        WHERE product_slug = ?
        """,
        (product_slug,),
    )

    rows = cursor.fetchall() or []
    matches: Dict[str, MatchReason] = {}
    for (
        cve_id,
        default_status,
        status,
        version,
        version_type,
        less_than,
        less_than_or_equal,
        greater_than,
        greater_than_or_equal,
    ) in rows:
        if query_version is not None:
            if not _version_entry_matches(
                query_version,
                default_status,
                status,
                version,
                version_type,
                less_than,
                less_than_or_equal,
                greater_than,
                greater_than_or_equal,
            ):
                continue
        reason = _derive_product_match_reason(default_status, status, version, version_type)
        previous = matches.get(cve_id, MatchReason.N_A)
        if reason > previous:
            matches[cve_id] = reason

    return matches.items()


def _version_entry_matches(
    query_version: CPEVersion,
    default_status: Optional[str],
    status: Optional[str],
    version: Optional[str],
    version_type: Optional[str],
    less_than: Optional[str],
    less_than_or_equal: Optional[str],
    greater_than: Optional[str],
    greater_than_or_equal: Optional[str],
) -> bool:
    status_norm = (status or "").strip().lower()
    default_norm = (default_status or "").strip().lower()
    effective_status = status_norm or default_norm

    if effective_status in UNAFFECTED_STATUS_MARKERS:
        return False

    has_explicit_bounds = any([less_than, less_than_or_equal, greater_than, greater_than_or_equal])

    bounds_result = _bounds_permit_version(
        query_version,
        less_than,
        less_than_or_equal,
        greater_than,
        greater_than_or_equal,
    )
    if bounds_result is False:
        return False

    version_result = _evaluate_version_field(
        query_version,
        version,
        version_type,
        effective_status,
        has_explicit_bounds,
    )
    if version_result is False:
        return False

    if bounds_result is True or version_result is True:
        return True

    if effective_status in AFFECTED_STATUS_MARKERS or not effective_status:
        return True

    return False


def _bounds_permit_version(
    query_version: CPEVersion,
    less_than: Optional[str],
    less_than_or_equal: Optional[str],
    greater_than: Optional[str],
    greater_than_or_equal: Optional[str],
) -> Optional[bool]:
    evaluated = False

    if less_than:
        lt_version = _safe_cpe_version(less_than)
        if lt_version:
            evaluated = True
            if not query_version < lt_version:
                return False

    if less_than_or_equal:
        lte_version = _safe_cpe_version(less_than_or_equal)
        if lte_version:
            evaluated = True
            if not query_version <= lte_version:
                return False

    if greater_than:
        gt_version = _safe_cpe_version(greater_than)
        if gt_version:
            evaluated = True
            if not query_version > gt_version:
                return False

    if greater_than_or_equal:
        gte_version = _safe_cpe_version(greater_than_or_equal)
        if gte_version:
            evaluated = True
            if not query_version >= gte_version:
                return False

    if evaluated:
        return True

    return None


def _evaluate_version_field(
    query_version: CPEVersion,
    version: Optional[str],
    version_type: Optional[str],
    status: str,
    has_explicit_bounds: bool,
) -> Optional[bool]:
    value = (version or "").strip()
    if not value:
        return None

    lowered = value.lower()
    if lowered in {"unspecified", "unknown", "n/a"}:
        return None

    candidates = _extract_version_candidates(value)
    if not candidates:
        candidates = VERSION_NUMBER_RE.findall(value)

    normalized_token = None
    if candidates:
        normalized_token = _normalize_version_token(candidates[-1])

    version_obj = _safe_cpe_version(normalized_token) if normalized_token else None

    if lowered.startswith("before ") or lowered.startswith("prior to "):
        if version_obj:
            return query_version < version_obj
        return None

    if " and earlier" in lowered or " and older" in lowered:
        if version_obj:
            return query_version <= version_obj
        return None

    if " and later" in lowered or " and newer" in lowered:
        if version_obj:
            return query_version >= version_obj
        return None

    if lowered.startswith("through "):
        if version_obj:
            return query_version <= version_obj
        return None

    if version_obj and _is_numeric_version_string(value):
        if has_explicit_bounds:
            return None
        return query_version == version_obj

    if version_obj and version_type and version_type.lower() == "inclusive":
        if has_explicit_bounds:
            return None
        return query_version == version_obj

    if version_obj and status in AFFECTED_STATUS_MARKERS and normalized_token:
        if has_explicit_bounds:
            return None
        return query_version == version_obj

    return None


def _is_numeric_version_string(value: str) -> bool:
    value = (value or "").strip()
    if not value:
        return False
    return bool(re.fullmatch(r"[0-9\.\-_]+", value))


def _derive_product_match_reason(
    default_status: Optional[str], status: Optional[str], version: Optional[str], version_type: Optional[str]
) -> MatchReason:
    status_norm = (status or "").strip().lower()
    default_norm = (default_status or "").strip().lower()

    if version or version_type:
        return MatchReason.VERSION_IN_RANGE

    if status_norm in AFFECTED_STATUS_MARKERS or default_norm in AFFECTED_STATUS_MARKERS:
        return MatchReason.GENERAL_PRODUCT_UNCERTAIN

    if status_norm in UNAFFECTED_STATUS_MARKERS or default_norm in UNAFFECTED_STATUS_MARKERS:
        return MatchReason.GENERAL_PRODUCT_UNCERTAIN

    return MatchReason.GENERAL_PRODUCT_OK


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
    value_str = str(value).strip()
    if not value_str:
        return None

    candidates = _extract_version_candidates(value_str)
    if not candidates:
        candidates = VERSION_NUMBER_RE.findall(value_str)

    normalized = _normalize_version_token(candidates[-1]) if candidates else None

    to_try = []
    if normalized:
        to_try.append(normalized)
    to_try.append(value_str)

    for candidate in to_try:
        try:
            version = CPEVersion(candidate)
            if version:
                return version
        except Exception:  # pragma: no cover - defensive
            continue

    return None
