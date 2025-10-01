"""Build orchestration for ingesting MITRE CVE data (CVE List v5)."""

from __future__ import annotations

import io
import json
import logging
import os
import re
import urllib.error
import urllib.request
import zipfile
from typing import Dict, Iterable, List, Optional, Tuple, Set

from modules.utils import SQLITE_TIMEOUT, get_database_connection

# MITRE ingestion writes exclusively to the vulnerability database and does not
# depend on other modules finishing beforehand. Scheduling it independently
# keeps long-running modules such as CPE search from blocking MITRE updates.
REQUIRES_BUILT_MODULES: List[str] = []

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
RESOURCES_DIR = os.path.join(SCRIPT_DIR, "resources")
CVELIST_ZIP_NAME = "cvelistV5-main.zip"
CVELIST_ZIP_PATH = os.path.join(RESOURCES_DIR, CVELIST_ZIP_NAME)
DEFAULT_CVELIST_ZIP_URL = (
    "https://github.com/CVEProject/cvelistV5/archive/refs/heads/main.zip"
)
DOWNLOAD_CHUNK_SIZE = 1024 * 1024  # 1 MiB

LOGGER = logging.getLogger(__name__)

PRODUCTS_TABLE = "mitre_products"
PRODUCT_AFFECTS_TABLE = "mitre_product_affects"
MITRE_PRODUCT_VULN_TABLE = "mitre_product_vuln"

_NORMALIZE_RE = re.compile(r"[^a-z0-9]+")


def _normalize_text(value: str) -> str:
    if not value:
        return ""
    normalized = _NORMALIZE_RE.sub(" ", value.lower())
    return " ".join(normalized.split())


def _make_product_slug(vendor: str, product: str) -> str:
    vendor = (vendor or "").strip().lower()
    product = (product or "").strip().lower()
    base = f"{vendor}::{product}"
    slug = _NORMALIZE_RE.sub("-", base)
    if slug.strip("-"):
        return slug.strip("-")
    fallback = vendor or product or "mitre"
    return _NORMALIZE_RE.sub("-", fallback).strip("-") or "mitre"


def install(silent: bool = False) -> None:  # noqa: D401
    """Install-time hook for the MITRE module (no-op)."""

    LOGGER.info("MITRE CVE module install hook invoked (no action required).")


def update(
    productdb_config: dict,
    vulndb_config: dict,
    module_config: dict,
    stop_update,
) -> Tuple[bool, List[str]]:
    """Perform a soft update by delegating to :func:`full_update`."""

    LOGGER.info("MITRE soft update delegated to full update.")
    return full_update(productdb_config, vulndb_config, module_config, stop_update)


def full_update(
    productdb_config: dict,
    vulndb_config: dict,
    module_config: dict,
    stop_update,
) -> Tuple[bool, List[str]]:
    """Download CVE List v5, ingest MITRE CVE records, and populate the vuln DB."""

    try:
        os.makedirs(RESOURCES_DIR, exist_ok=True)

        zip_url = module_config.get("CVELIST_ZIP_URL", DEFAULT_CVELIST_ZIP_URL)
        batch_size = int(module_config.get("BATCH_SAVE_SIZE", 1000))
        start_year = int(module_config.get("START_YEAR", 0) or 0)

        product_conn = None
        product_cursor = None
        if productdb_config:
            product_conn = get_database_connection(
                productdb_config, sqlite_timeout=SQLITE_TIMEOUT
            )
            product_cursor = product_conn.cursor()
            _initialize_product_database(product_cursor)
            _clear_product_database(product_cursor)
            product_conn.commit()

        if not _download_cvelist_zip(zip_url, CVELIST_ZIP_PATH, stop_update):
            return False, []
        if stop_update.is_set():
            LOGGER.warning("MITRE update aborted before ingestion.")
            return False, []

        processed = _ingest_zip_into_database(
            zip_path=CVELIST_ZIP_PATH,
            vulndb_config=vulndb_config,
            batch_size=batch_size,
            start_year=start_year,
            stop_update=stop_update,
            product_cursor=product_cursor,
        )

        if stop_update.is_set():
            LOGGER.warning("MITRE update aborted mid-ingestion.")
            return False, []

        if product_conn:
            product_conn.commit()

        LOGGER.info("MITRE ingestion completed: %d CVE records processed", processed)
        return True, [CVELIST_ZIP_PATH]

    except Exception:  # pragma: no cover - defensive logging
        LOGGER.exception("MITRE full update failed")
        return False, []
    finally:
        if product_cursor:
            product_cursor.close()
        if product_conn:
            product_conn.close()


# ---------------------------------------------------------------------------
# Download helpers
# ---------------------------------------------------------------------------


def _download_cvelist_zip(url: str, dest_path: str, stop_update) -> bool:
    """Download the CVE List v5 archive to ``dest_path`` if necessary."""

    tmp_path = dest_path + ".tmp"
    try:
        LOGGER.info("Downloading CVE List v5 archive from %s", url)
        with urllib.request.urlopen(url, timeout=120) as response, open(
            tmp_path, "wb"
        ) as download_file:
            while True:
                if stop_update.is_set():
                    LOGGER.warning("Download aborted due to stop request.")
                    return False
                chunk = response.read(DOWNLOAD_CHUNK_SIZE)
                if not chunk:
                    break
                download_file.write(chunk)

        os.replace(tmp_path, dest_path)
        LOGGER.info("CVE List v5 archive saved to %s", dest_path)
        return True
    except urllib.error.URLError:
        LOGGER.exception("Failed to download CVE List v5 archive")
        return False
    finally:
        if os.path.exists(tmp_path):
            try:
                if not (os.path.exists(dest_path) and os.path.samefile(tmp_path, dest_path)):
                    os.remove(tmp_path)
            except (FileNotFoundError, OSError):
                pass


# ---------------------------------------------------------------------------
# Database initialisation and ingestion
# ---------------------------------------------------------------------------


def _ingest_zip_into_database(
    zip_path: str,
    vulndb_config: dict,
    batch_size: int,
    start_year: int,
    stop_update,
    product_cursor=None,
) -> int:
    """Read CVE JSON documents from ``zip_path`` and store them in the vuln DB."""

    conn = get_database_connection(vulndb_config, sqlite_timeout=SQLITE_TIMEOUT)
    cursor = conn.cursor()

    try:
        _initialize_database(cursor)
        _clear_existing_data(cursor)
        conn.commit()

        mitre_rows: List[Tuple] = []
        reference_rows: List[Tuple] = []
        cpe_rows: List[Tuple] = []
        product_rows: List[Tuple] = []
        product_affect_rows: List[Tuple] = []
        unique_product_slugs: Set[str] = set()
        total_product_affects = 0
        processed = 0

        with zipfile.ZipFile(zip_path, mode="r") as archive:
            json_members = [
                name
                for name in archive.namelist()
                if name.endswith(".json") and "/cves/" in name
            ]

            LOGGER.info("MITRE archive contains %d CVE JSON files", len(json_members))

            for idx, member_name in enumerate(json_members, start=1):
                if stop_update.is_set():
                    break

                try:
                    with archive.open(member_name) as member_fp:
                        record = json.load(
                            io.TextIOWrapper(member_fp, encoding="utf-8", newline="")
                        )
                except Exception as exc:
                    LOGGER.warning("Skipping %s due to parse error: %s", member_name, exc)
                    continue

                parsed = _transform_record(record, start_year)
                if not parsed:
                    continue

                row, refs, cpes, prod_rows, prod_affects = parsed
                mitre_rows.append(row)
                reference_rows.extend(refs)
                cpe_rows.extend(cpes)
                if product_cursor is not None:
                    product_rows.extend(prod_rows)
                    unique_product_slugs.update(row[0] for row in prod_rows)
                product_affect_rows.extend(prod_affects)
                total_product_affects += len(prod_affects)
                processed += 1

                if processed % 5000 == 0:
                    LOGGER.info("Processed %d MITRE CVE records", processed)

                if len(mitre_rows) >= batch_size:
                    _flush_batches(
                        cursor, mitre_rows, reference_rows, cpe_rows, product_affect_rows
                    )
                    conn.commit()
                    if product_cursor is not None:
                        _flush_product_batches(product_cursor, product_rows, product_affect_rows)
                    mitre_rows.clear()
                    reference_rows.clear()
                    cpe_rows.clear()
                    product_affect_rows.clear()
                    if product_cursor is not None:
                        product_rows.clear()

        if mitre_rows or reference_rows or cpe_rows or product_affect_rows:
            _flush_batches(
                cursor,
                mitre_rows,
                reference_rows,
                cpe_rows,
                product_affect_rows,
            )
            conn.commit()
        if product_cursor is not None and (product_rows or product_affect_rows):
            _flush_product_batches(product_cursor, product_rows, product_affect_rows)
            product_rows.clear()
            product_affect_rows.clear()

        if product_cursor is not None:
            LOGGER.info(
                "MITRE ingestion processed %d unique products and %d product impact entries",
                len(unique_product_slugs),
                total_product_affects,
            )

        return processed

    finally:
        cursor.close()
        conn.close()


def refresh_products_from_vulndb(
    productdb_config: dict,
    vulndb_config: dict,
    batch_size: int = 2000,
) -> Tuple[int, int]:
    """Repopulate MITRE product tables from existing vulnerability data."""

    if not productdb_config:
        raise ValueError("Product database configuration is required for MITRE refresh")

    product_conn = get_database_connection(productdb_config, sqlite_timeout=SQLITE_TIMEOUT)
    product_cursor = product_conn.cursor()

    vulndb_conn = get_database_connection(vulndb_config, sqlite_timeout=SQLITE_TIMEOUT)
    vulndb_cursor = vulndb_conn.cursor()

    try:
        _initialize_product_database(product_cursor)
        _clear_product_database(product_cursor)
        product_conn.commit()

        try:
            vulndb_cursor.execute(
                f"""
                SELECT
                    product_slug,
                    cve_id,
                    vendor,
                    product,
                    normalized_vendor,
                    normalized_product,
                    normalized_vendor_product,
                    default_status,
                    status,
                    version,
                    version_type,
                    less_than,
                    less_than_or_equal,
                    greater_than,
                    greater_than_or_equal,
                    raw_version_entry
                FROM {MITRE_PRODUCT_VULN_TABLE}
                ORDER BY product_slug, cve_id
                """
            )
        except Exception as exc:  # pragma: no cover - defensive fallback
            raise RuntimeError(
                "MITRE product data not found in vulnerability database"
            ) from exc

        unique_slugs: Set[str] = set()
        total_affects = 0

        while True:
            rows = vulndb_cursor.fetchmany(batch_size)
            if not rows:
                break

            product_rows: List[Tuple] = []
            product_affect_rows: List[Tuple] = []

            for row in rows:
                (
                    product_slug,
                    cve_id,
                    vendor,
                    product,
                    normalized_vendor,
                    normalized_product,
                    normalized_vendor_product,
                    default_status,
                    status,
                    version,
                    version_type,
                    less_than,
                    less_than_or_equal,
                    greater_than,
                    greater_than_or_equal,
                    raw_version_entry,
                ) = row

                if product_slug not in unique_slugs:
                    product_rows.append(
                        (
                            product_slug,
                            vendor,
                            product,
                            normalized_vendor,
                            normalized_product,
                            normalized_vendor_product,
                        )
                    )
                    unique_slugs.add(product_slug)

                product_affect_rows.append(
                    (
                        product_slug,
                        cve_id,
                        vendor,
                        product,
                        normalized_vendor,
                        normalized_product,
                        normalized_vendor_product,
                        default_status,
                        status,
                        version,
                        version_type,
                        less_than,
                        less_than_or_equal,
                        greater_than,
                        greater_than_or_equal,
                        raw_version_entry,
                    )
                )
                total_affects += 1

            if product_rows or product_affect_rows:
                _flush_product_batches(product_cursor, product_rows, product_affect_rows)
                product_conn.commit()

        LOGGER.info(
            "MITRE product refresh populated %d unique products and %d product impact entries",
            len(unique_slugs),
            total_affects,
        )

        return len(unique_slugs), total_affects

    finally:
        vulndb_cursor.close()
        vulndb_conn.close()
        product_cursor.close()
        product_conn.close()


def _initialize_database(cursor) -> None:
    """Create the tables required for storing MITRE CVE information."""

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS mitre (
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
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS mitre_reference (
            cve_id TEXT NOT NULL,
            url TEXT NOT NULL,
            name TEXT,
            tags TEXT,
            PRIMARY KEY (cve_id, url)
        );
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS mitre_cpe (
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
                default_status,
                version,
                status,
                less_than,
                less_than_or_equal,
                greater_than,
                greater_than_or_equal,
                version_type
            )
        );
        """
    )

    cursor.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {MITRE_PRODUCT_VULN_TABLE} (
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
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_mitre_cve_id ON mitre(cve_id);
        """
    )
    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_mitre_reference_url ON mitre_reference(url);
        """
    )
    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_mitre_cpe ON mitre_cpe(cpe);
        """
    )
    cursor.execute(
        f"""
        CREATE INDEX IF NOT EXISTS idx_mitre_product_vuln_slug
        ON {MITRE_PRODUCT_VULN_TABLE}(product_slug);
        """
    )
    cursor.execute(
        f"""
        CREATE INDEX IF NOT EXISTS idx_mitre_product_vuln_cve
        ON {MITRE_PRODUCT_VULN_TABLE}(cve_id);
        """
    )


def _clear_existing_data(cursor) -> None:
    """Remove previous MITRE data prior to a fresh ingestion."""

    cursor.execute("DELETE FROM mitre_reference;")
    cursor.execute("DELETE FROM mitre_cpe;")
    cursor.execute(f"DELETE FROM {MITRE_PRODUCT_VULN_TABLE};")
    cursor.execute("DELETE FROM mitre;")


def _flush_batches(
    cursor,
    mitre_rows: Iterable[Tuple],
    reference_rows: Iterable[Tuple],
    cpe_rows: Iterable[Tuple],
    product_affect_rows: Iterable[Tuple],
) -> None:
    """Write accumulated rows to the database in a single transaction."""

    if mitre_rows:
        cursor.executemany(
            """
            INSERT OR REPLACE INTO mitre (
                cve_id,
                description,
                description_lang,
                severity,
                published,
                last_modified,
                cvss_version,
                base_score,
                cvss_vector,
                assigner,
                raw_record
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            mitre_rows,
        )

    if reference_rows:
        cursor.executemany(
            """
            INSERT OR REPLACE INTO mitre_reference (
                cve_id,
                url,
                name,
                tags
            ) VALUES (?, ?, ?, ?);
            """,
            reference_rows,
        )

    if cpe_rows:
        cursor.executemany(
            """
            INSERT OR IGNORE INTO mitre_cpe (
                cve_id,
                cpe,
                default_status,
                version,
                status,
                less_than,
                less_than_or_equal,
                greater_than,
                greater_than_or_equal,
                version_type
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            cpe_rows,
        )

    if product_affect_rows:
        cursor.executemany(
            f"""
            INSERT OR REPLACE INTO {MITRE_PRODUCT_VULN_TABLE} (
                product_slug,
                cve_id,
                vendor,
                product,
                normalized_vendor,
                normalized_product,
                normalized_vendor_product,
                default_status,
                status,
                version,
                version_type,
                less_than,
                less_than_or_equal,
                greater_than,
                greater_than_or_equal,
                raw_version_entry
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            product_affect_rows,
        )


def _initialize_product_database(cursor) -> None:
    cursor.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {PRODUCTS_TABLE} (
            product_slug TEXT PRIMARY KEY,
            vendor TEXT,
            product TEXT,
            normalized_vendor TEXT,
            normalized_product TEXT,
            normalized_vendor_product TEXT
        );
        """
    )

    cursor.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {PRODUCT_AFFECTS_TABLE} (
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
        """
    )

    cursor.execute(
        f"""
        CREATE INDEX IF NOT EXISTS idx_mitre_products_normalized
        ON {PRODUCTS_TABLE}(normalized_vendor_product);
        """
    )
    cursor.execute(
        f"""
        CREATE INDEX IF NOT EXISTS idx_mitre_product_affects_slug
        ON {PRODUCT_AFFECTS_TABLE}(product_slug);
        """
    )
    cursor.execute(
        f"""
        CREATE INDEX IF NOT EXISTS idx_mitre_product_affects_cve
        ON {PRODUCT_AFFECTS_TABLE}(cve_id);
        """
    )


def _clear_product_database(cursor) -> None:
    cursor.execute(f"DELETE FROM {PRODUCT_AFFECTS_TABLE};")
    cursor.execute(f"DELETE FROM {PRODUCTS_TABLE};")


def _flush_product_batches(
    cursor,
    product_rows: Iterable[Tuple],
    product_affect_rows: Iterable[Tuple],
) -> None:
    if product_rows:
        cursor.executemany(
            f"""
            INSERT OR IGNORE INTO {PRODUCTS_TABLE} (
                product_slug,
                vendor,
                product,
                normalized_vendor,
                normalized_product,
                normalized_vendor_product
            ) VALUES (?, ?, ?, ?, ?, ?);
            """,
            product_rows,
        )

    if product_affect_rows:
        cursor.executemany(
            f"""
            INSERT OR REPLACE INTO {PRODUCT_AFFECTS_TABLE} (
                product_slug,
                cve_id,
                vendor,
                product,
                normalized_vendor,
                normalized_product,
                normalized_vendor_product,
                default_status,
                status,
                version,
                version_type,
                less_than,
                less_than_or_equal,
                greater_than,
                greater_than_or_equal,
                raw_version_entry
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            product_affect_rows,
        )

# ---------------------------------------------------------------------------
# Record transformation helpers
# ---------------------------------------------------------------------------


def _transform_record(
    record: Dict,
    start_year: int,
) -> Optional[Tuple[Tuple, List[Tuple], List[Tuple], List[Tuple], List[Tuple]]]:
    """Convert a CVE JSON record into database-ready row tuples."""

    if not isinstance(record, dict):
        LOGGER.debug("Skipping non-dict MITRE entry: %r", type(record))
        return None

    cve_meta = record.get("cveMetadata", {})
    cve_id = cve_meta.get("cveId")
    if not cve_id:
        return None

    try:
        year = int(cve_id.split("-")[1])
    except (IndexError, ValueError):
        year = 0

    if start_year and year and year < start_year:
        return None

    containers = record.get("containers", {})
    cna = containers.get("cna", {})

    description, description_lang = _extract_description(cna.get("descriptions", []))
    cvss_version, base_score, cvss_vector, severity = _extract_cvss_information(containers)

    published = cve_meta.get("datePublished", "")
    last_modified = cve_meta.get("dateUpdated", "")
    assigner = (
        cve_meta.get("assignerShortName")
        or cve_meta.get("assignerOrgId")
        or cve_meta.get("assignerOrganization")
        or ""
    )

    raw_record = json.dumps(record, ensure_ascii=False)

    mitre_row = (
        cve_id,
        description,
        description_lang,
        severity or "",
        published or "",
        last_modified or "",
        cvss_version or "",
        _safe_float(base_score),
        cvss_vector or "",
        assigner or "",
        raw_record,
    )

    references = _extract_references(cve_id, cna.get("references", []))
    cpe_rows = _extract_cpe_rows(cve_id, containers.get("adp", []))
    product_rows, product_affect_rows = _extract_product_data(cve_id, cna.get("affected", []))

    return mitre_row, references, cpe_rows, product_rows, product_affect_rows


def _extract_description(descriptions: List[Dict]) -> Tuple[str, str]:
    for entry in descriptions:
        if entry.get("lang", "").lower() == "en":
            return entry.get("value", "").strip(), entry.get("lang", "")
    if descriptions:
        first = descriptions[0]
        return first.get("value", "").strip(), first.get("lang", "")
    return "", ""


def _extract_cvss_information(containers: Dict) -> Tuple[str, Optional[float], str, str]:
    def select_metric(metrics: Iterable[Dict]) -> Optional[Dict]:
        priority = ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"]
        for metric in metrics or []:
            for key in priority:
                if key in metric:
                    payload = metric[key]
                    payload["_metric_key"] = key
                    return payload
        return None

    cna_metric = select_metric(containers.get("cna", {}).get("metrics", []))
    adp_metric = None
    if not cna_metric:
        for adp_entry in containers.get("adp", []):
            adp_metric = select_metric(adp_entry.get("metrics", []))
            if adp_metric:
                break

    metric = cna_metric or adp_metric or {}

    version = metric.get("version")
    if not version and metric.get("_metric_key"):
        version = metric["_metric_key"].replace("cvss", "").replace("_", ".")

    base_score = metric.get("baseScore")
    cvss_vector = metric.get("vectorString") or metric.get("vector") or ""
    severity = metric.get("baseSeverity") or metric.get("severity") or ""

    return version or "", base_score, cvss_vector, severity


def _extract_references(cve_id: str, references: List[Dict]) -> List[Tuple]:
    rows: List[Tuple] = []
    for ref in references or []:
        url = ref.get("url")
        if not url:
            continue
        name = ref.get("name", "")
        tags = ref.get("tags")
        tags_json = json.dumps(tags, ensure_ascii=False) if tags else ""
        rows.append((cve_id, url, name, tags_json))
    return rows


def _extract_cpe_rows(cve_id: str, adp_entries: List[Dict]) -> List[Tuple]:
    rows: List[Tuple] = []
    for adp_entry in adp_entries or []:
        for affected in adp_entry.get("affected", []) or []:
            cpes = affected.get("cpes") or []
            if not cpes:
                continue
            default_status = affected.get("defaultStatus", "")
            versions = affected.get("versions") or []

            if not versions:
                for cpe in cpes:
                    rows.append(
                        (
                            cve_id,
                            cpe,
                            default_status or "",
                            "",
                            "",
                            "",
                            "",
                            "",
                            "",
                            "",
                        )
                    )
                continue

            for version in versions:
                version_val = version.get("version", "")
                status = version.get("status", "")
                less_than = version.get("lessThan", "")
                less_than_or_equal = version.get("lessThanOrEqual", "")
                greater_than = version.get("greaterThan", "")
                greater_than_or_equal = version.get("greaterThanOrEqual", "")
                version_type = version.get("versionType", "")

                for cpe in cpes:
                    rows.append(
                        (
                            cve_id,
                            cpe,
                            default_status or "",
                            version_val or "",
                            status or "",
                            less_than or "",
                            less_than_or_equal or "",
                            greater_than or "",
                            greater_than_or_equal or "",
                            version_type or "",
                        )
                    )

    return rows


def _safe_float(value: Optional[float]) -> Optional[float]:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _extract_product_data(
    cve_id: str,
    affected_entries: List[Dict],
) -> Tuple[List[Tuple], List[Tuple]]:
    product_rows: List[Tuple] = []
    affect_rows: List[Tuple] = []

    for affected in affected_entries or []:
        vendor = affected.get("vendor", "") or ""
        product = affected.get("product", "") or ""
        if not vendor and not product:
            continue

        slug = _make_product_slug(vendor, product)
        normalized_vendor = _normalize_text(vendor)
        normalized_product = _normalize_text(product)
        normalized_vendor_product = _normalize_text(f"{vendor} {product}")

        product_rows.append(
            (
                slug,
                vendor,
                product,
                normalized_vendor,
                normalized_product,
                normalized_vendor_product,
            )
        )

        default_status = affected.get("defaultStatus", "") or ""
        versions = affected.get("versions") or []

        if versions:
            for version in versions:
                affect_rows.append(
                    (
                        slug,
                        cve_id,
                        vendor,
                        product,
                        normalized_vendor,
                        normalized_product,
                        normalized_vendor_product,
                        default_status,
                        version.get("status", "") or "",
                        version.get("version", "") or "",
                        version.get("versionType", "") or "",
                        version.get("lessThan", "") or "",
                        version.get("lessThanOrEqual", "") or "",
                        version.get("greaterThan", "") or "",
                        version.get("greaterThanOrEqual", "") or "",
                        json.dumps(version, ensure_ascii=False) if version else "",
                    )
                )
        else:
            affect_rows.append(
                (
                    slug,
                    cve_id,
                    vendor,
                    product,
                    normalized_vendor,
                    normalized_product,
                    normalized_vendor_product,
                    default_status,
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                )
            )

    return product_rows, affect_rows
