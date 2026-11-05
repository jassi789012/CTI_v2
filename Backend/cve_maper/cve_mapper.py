"""
CVE Mapper — NVD Fetch + OSINT Enrichment
==========================================
Fetches CVE data from NVD REST API, then enriches each CVE with
threat intelligence from multiple free OSINT sources:

  1. NVD          — base CVE data, CVSS, CPE, references
  2. CVE.org      — CNA descriptions, workarounds, solutions
  3. CISA KEV     — Known Exploited Vulnerabilities catalog
  4. FIRST EPSS   — Exploit Prediction Scoring System
  5. OSV.dev      — open-source affected packages
  6. Exploit-DB   — exploit reference extraction from NVD refs
  7. MITRE ATT&CK — technique mapping via CWE→CAPEC→ATT&CK chain

All OSINT sources are fetched **in parallel** per CVE using
ThreadPoolExecutor, with per-source thread-safe rate limiters.

Usage:
    python cve_mapper.py CVE-2024-1234,CVE-2024-5678,CVE-2023-9999

Requires:
    - NIST_API_KEY in .env (optional, increases NVD rate limit)
"""

import json
import logging
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv

# ─── Paths ───────────────────────────────────────────────────────────────────
SCRIPT_DIR = Path(__file__).resolve().parent        # Backend/cve_maper/
BACKEND_DIR = SCRIPT_DIR.parent                     # Backend/
ENV_PATH = BACKEND_DIR.parent / ".env"              # CTI_V2/.env

# Add Backend to sys.path so we can import db_manager
sys.path.insert(0, str(BACKEND_DIR))

load_dotenv(dotenv_path=ENV_PATH)
from db_manager import DBManager

# ─── Config ──────────────────────────────────────────────────────────────────
NVD_API_KEY = os.getenv("NIST_API_KEY", "")
NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

logger = logging.getLogger(__name__)


# ═════════════════════════════════════════════════════════════════════════════
# Thread-Safe Rolling-Window Rate Limiter
# ═════════════════════════════════════════════════════════════════════════════

class RateLimiter:
    """
    Generic thread-safe rolling-window rate limiter.

    Parameters:
        max_requests: Maximum requests allowed within *window* seconds.
        window:       Rolling window duration in seconds.
        min_gap:      Minimum gap between consecutive requests (seconds).
        name:         Label for log messages.
    """

    def __init__(self, max_requests: int, window: float,
                 min_gap: float = 0.0, name: str = ""):
        self.max_requests = max_requests
        self.window = window
        self.min_gap = min_gap
        self.name = name
        self._timestamps: list[float] = []
        self._lock = threading.Lock()

    def wait(self):
        """Block until it is safe to make the next request."""
        while True:
            with self._lock:
                now = time.time()
                # Purge timestamps outside the rolling window
                self._timestamps = [
                    t for t in self._timestamps if now - t < self.window
                ]

                # Check rate-limit capacity
                if len(self._timestamps) >= self.max_requests:
                    wait_time = self._timestamps[0] + self.window - now + 0.5
                elif (self._timestamps and self.min_gap > 0 and
                      (now - self._timestamps[-1]) < self.min_gap):
                    wait_time = self.min_gap - (now - self._timestamps[-1])
                else:
                    # Safe to proceed — record timestamp and return
                    self._timestamps.append(time.time())
                    return

            # Sleep *outside* the lock so other threads aren't blocked
            tag = f"[{self.name}] " if self.name else ""
            print(f"  {tag}Rate limit: waiting {wait_time:.1f}s")
            time.sleep(wait_time)

    def backoff(self, seconds: float = 30.0):
        """Back off after a rate-limit error (e.g. 403 / 429)."""
        tag = f"[{self.name}] " if self.name else ""
        print(f"  {tag}Backing off {seconds:.0f}s...")
        time.sleep(seconds)
        with self._lock:
            self._timestamps.clear()


# ─── Source-specific rate limiter instances ───────────────────────────────────

_nvd_limiter = RateLimiter(
    max_requests=50 if NVD_API_KEY else 5,
    window=30,
    min_gap=2.0 if NVD_API_KEY else 6.5,
    name="NVD",
)
_cveorg_limiter = RateLimiter(max_requests=8, window=1.0, name="CVE.org")
_epss_limiter   = RateLimiter(max_requests=20, window=10.0, name="EPSS")
_osv_limiter    = RateLimiter(max_requests=20, window=10.0, name="OSV")


# ═════════════════════════════════════════════════════════════════════════════
# Cached Catalog — lazy-loading cache for large remote JSON files
# ═════════════════════════════════════════════════════════════════════════════

class CachedCatalog:
    """
    Thread-safe lazy-loading cache for large remote JSON files.
    Downloads once, then serves from memory for *ttl* seconds.
    """

    def __init__(self, url: str, ttl: float = 86400, name: str = ""):
        self.url = url
        self.ttl = ttl
        self.name = name
        self._data = None
        self._fetched_at: float = 0
        self._lock = threading.Lock()
        self._index: dict | None = None          # optional pre-built index

    def get_raw(self):
        """Return the raw parsed JSON, downloading if stale / first call."""
        with self._lock:
            if self._data is not None and (time.time() - self._fetched_at) < self.ttl:
                return self._data
            need_fetch = True

        if not need_fetch:
            return self._data

        tag = f"[{self.name}] " if self.name else ""
        print(f"  {tag}Downloading catalog...")
        try:
            resp = requests.get(self.url, timeout=180)
            resp.raise_for_status()
            data = resp.json()
            with self._lock:
                self._data = data
                self._fetched_at = time.time()
                self._index = None                 # invalidate stale index
            print(f"  {tag}Catalog loaded ({len(resp.content) // 1024} KB)")
            return data
        except Exception as e:
            print(f"  {tag}Failed to download catalog: {e}")
            with self._lock:
                return self._data                  # stale data is better than none


# ─── Catalog singletons ──────────────────────────────────────────────────────

_kev_catalog = CachedCatalog(
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    ttl=86400,
    name="CISA-KEV",
)

_attack_stix = CachedCatalog(
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json",
    ttl=86400,
    name="ATT&CK-STIX",
)

_capec_stix = CachedCatalog(
    "https://raw.githubusercontent.com/mitre/cti/"
    "master/capec/2.1/stix-capec.json",
    ttl=86400,
    name="CAPEC-STIX",
)


# ═════════════════════════════════════════════════════════════════════════════
# ATT&CK Mapping Index  (CWE → CAPEC → ATT&CK technique)
# ═════════════════════════════════════════════════════════════════════════════

_attack_index: dict | None = None
_attack_index_lock = threading.Lock()


def _build_attack_index() -> dict:
    """
    Build a lookup  CWE-ID → list[{technique_id, technique_name, tactic_id,
    tactic_name, justification}]  by chaining CAPEC STIX and ATT&CK STIX.
    """
    # ── 1. ATT&CK STIX: parse tactics (shortname → tactic_id/name) ──────
    attack_data = _attack_stix.get_raw()
    if not attack_data:
        return {}

    shortname_to_tactic: dict[str, dict] = {}
    for obj in attack_data.get("objects", []):
        if obj.get("type") == "x-mitre-tactic":
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    shortname_to_tactic[obj.get("x_mitre_shortname", "")] = {
                        "tactic_id": ref.get("external_id", ""),
                        "tactic_name": obj.get("name", ""),
                    }

    # ── 2. ATT&CK STIX: parse techniques (CAPEC → techniques) ───────────
    capec_to_techniques: dict[str, list[dict]] = {}
    for obj in attack_data.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        tech_id = None
        tech_name = obj.get("name", "")
        capec_ids = []
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                tech_id = ref.get("external_id")
            elif ref.get("source_name") == "capec":
                capec_ids.append(ref.get("external_id", ""))

        if not tech_id:
            continue

        # Resolve kill-chain phases to tactic IDs/names
        tactics = []
        for phase in obj.get("kill_chain_phases", []):
            if phase.get("kill_chain_name") == "mitre-attack":
                info = shortname_to_tactic.get(phase.get("phase_name", ""))
                if info:
                    tactics.append(info)

        for capec_id in capec_ids:
            capec_to_techniques.setdefault(capec_id, []).append({
                "technique_id": tech_id,
                "technique_name": tech_name,
                "tactics": tactics,
            })

    # ── 3. CAPEC STIX: parse CWE → CAPEC mapping ────────────────────────
    capec_data = _capec_stix.get_raw()
    if not capec_data:
        # Without CAPEC data we can't map CWE → ATT&CK
        return {}

    cwe_to_capec: dict[str, set[str]] = {}
    for obj in capec_data.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        capec_id = None
        cwe_ids: list[str] = []
        for ref in obj.get("external_references", []):
            src = ref.get("source_name", "")
            if src == "capec":
                capec_id = ref.get("external_id")
            elif src == "cwe":
                cwe_ids.append(ref.get("external_id", ""))
        if capec_id:
            for cwe_id in cwe_ids:
                cwe_to_capec.setdefault(cwe_id, set()).add(capec_id)

    # ── 4. Chain: CWE → CAPEC → ATT&CK techniques ───────────────────────
    cwe_to_attack: dict[str, list[dict]] = {}
    for cwe_id, capec_ids in cwe_to_capec.items():
        techniques: list[dict] = []
        seen: set[str] = set()
        for capec_id in capec_ids:
            for tech in capec_to_techniques.get(capec_id, []):
                tid = tech["technique_id"]
                if tid in seen:
                    continue
                seen.add(tid)
                for tactic in (tech["tactics"] or [{"tactic_id": "", "tactic_name": "Unknown"}]):
                    techniques.append({
                        "tactic_id": tactic.get("tactic_id", ""),
                        "tactic_name": tactic.get("tactic_name", "Unknown"),
                        "technique_id": tid,
                        "technique_name": tech["technique_name"],
                        "justification": f"Mapped via CWE→CAPEC→ATT&CK chain "
                                         f"({cwe_id} → {capec_id} → {tid})",
                    })
        if techniques:
            cwe_to_attack[cwe_id] = techniques

    print(f"  [ATT&CK] Index built: {len(cwe_to_attack)} CWEs mapped")
    return cwe_to_attack


def _get_attack_index() -> dict:
    """Lazy-initialize and return the CWE→ATT&CK index."""
    global _attack_index
    with _attack_index_lock:
        if _attack_index is None:
            _attack_index = _build_attack_index()
        return _attack_index


# ═════════════════════════════════════════════════════════════════════════════
# NVD Data Fetcher  (preserved from original)
# ═════════════════════════════════════════════════════════════════════════════

def fetch_nvd_data(cve_id: str, max_retries: int = 3) -> dict:
    """
    Fetch CVE data from NVD REST API and parse into a flat dict.
    Respects NVD rate limits using the global rolling-window limiter.

    Returns a dict with all the fields needed by db_manager.save_cve_nvd_data()
    or None on failure.
    """
    url = f"{NVD_BASE_URL}?cveId={cve_id}"
    headers = {}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    for attempt in range(1, max_retries + 1):
        # Wait for rate limiter before making the request
        _nvd_limiter.wait()

        print(f"  [NVD] Fetching {cve_id}...", end=" ")

        try:
            resp = requests.get(url, headers=headers, timeout=30)

            if resp.status_code == 403:
                print(f"403 Forbidden (attempt {attempt}/{max_retries})")
                _nvd_limiter.backoff(30.0)
                continue

            if resp.status_code == 429:
                print(f"429 Too Many Requests (attempt {attempt}/{max_retries})")
                _nvd_limiter.backoff(35.0)
                continue

            resp.raise_for_status()
            data = resp.json()
            break

        except requests.RequestException as e:
            print(f"FAILED ({e})")
            if attempt < max_retries:
                time.sleep(5)
                continue
            return None
    else:
        print(f"  [NVD] All {max_retries} attempts failed for {cve_id}")
        return None

    # Parse the NVD 2.0 response
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        print("NOT FOUND")
        return None

    cve_item = vulns[0].get("cve", {})
    print("OK")

    return _parse_nvd_cve(cve_id, cve_item, data)


def _parse_nvd_cve(cve_id: str, cve_item: dict, raw_response: dict) -> dict:
    """Extract all needed fields from NVD 2.0 CVE item."""

    # ── Description ──────────────────────────────────────────────────────
    descriptions = cve_item.get("descriptions", [])
    description = ""
    for d in descriptions:
        if d.get("lang") == "en":
            description = d.get("value", "")
            break
    if not description and descriptions:
        description = descriptions[0].get("value", "")

    # ── CWE ──────────────────────────────────────────────────────────────
    cwe_id = None
    cwe_name = None
    weaknesses = cve_item.get("weaknesses", [])
    for w in weaknesses:
        for desc in w.get("description", []):
            if desc.get("lang") == "en" and desc.get("value", "").startswith("CWE-"):
                cwe_id = desc["value"]
                break
        if cwe_id:
            break

    # ── CVSS Metrics ─────────────────────────────────────────────────────
    metrics = cve_item.get("metrics", {})
    cvss_data = _extract_cvss(metrics)

    # ── Dates ────────────────────────────────────────────────────────────
    published = cve_item.get("published", "")
    last_modified = cve_item.get("lastModified", "")

    # ── References ───────────────────────────────────────────────────────
    references = cve_item.get("references", [])
    ref_list = []
    for ref in references:
        ref_list.append({
            "url": ref.get("url", ""),
            "tags": ref.get("tags", []),
        })

    # ── Affected Products (CPE) ──────────────────────────────────────────
    affected_products = _extract_affected_products(cve_item)

    return {
        "description": description,
        "cwe_id": cwe_id,
        "cwe_name": cwe_name,
        "cvss_version": cvss_data.get("version"),
        "cvss_vector": cvss_data.get("vector_string"),
        "attack_vector": cvss_data.get("attack_vector"),
        "attack_complexity": cvss_data.get("attack_complexity"),
        "privileges_required": cvss_data.get("privileges_required"),
        "user_interaction": cvss_data.get("user_interaction"),
        "scope": cvss_data.get("scope"),
        "confidentiality_impact": cvss_data.get("confidentiality_impact"),
        "integrity_impact": cvss_data.get("integrity_impact"),
        "availability_impact": cvss_data.get("availability_impact"),
        "base_score": cvss_data.get("base_score"),
        "severity": cvss_data.get("severity"),
        "published_date": published,
        "last_modified_date": last_modified,
        "reference_urls": ref_list,
        "affected_products": affected_products,
        "nvd_raw": raw_response,
    }


def _extract_cvss(metrics: dict) -> dict:
    """Extract CVSS data, preferring v3.1 > v3.0 > v2.0."""
    result = {
        "version": None, "vector_string": None, "attack_vector": None,
        "attack_complexity": None, "privileges_required": None,
        "user_interaction": None, "scope": None,
        "confidentiality_impact": None, "integrity_impact": None,
        "availability_impact": None, "base_score": None, "severity": None,
    }

    # Try CVSS v3.1 first, then v3.0
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key, [])
        if entries:
            cvss = entries[0].get("cvssData", {})
            result["version"] = cvss.get("version")
            result["vector_string"] = cvss.get("vectorString")
            result["attack_vector"] = cvss.get("attackVector")
            result["attack_complexity"] = cvss.get("attackComplexity")
            result["privileges_required"] = cvss.get("privilegesRequired")
            result["user_interaction"] = cvss.get("userInteraction")
            result["scope"] = cvss.get("scope")
            result["confidentiality_impact"] = cvss.get("confidentialityImpact")
            result["integrity_impact"] = cvss.get("integrityImpact")
            result["availability_impact"] = cvss.get("availabilityImpact")
            result["base_score"] = cvss.get("baseScore")
            result["severity"] = entries[0].get("exploitabilityScore") and \
                cvss.get("baseSeverity")
            # baseSeverity is directly in cvssData for v3
            if not result["severity"]:
                result["severity"] = cvss.get("baseSeverity")
            return result

    # Fallback to CVSS v2
    v2_entries = metrics.get("cvssMetricV2", [])
    if v2_entries:
        cvss = v2_entries[0].get("cvssData", {})
        result["version"] = cvss.get("version")
        result["vector_string"] = cvss.get("vectorString")
        result["attack_vector"] = cvss.get("accessVector")
        result["attack_complexity"] = cvss.get("accessComplexity")
        result["base_score"] = cvss.get("baseScore")
        result["severity"] = v2_entries[0].get("baseSeverity")
        result["confidentiality_impact"] = cvss.get("confidentialityImpact")
        result["integrity_impact"] = cvss.get("integrityImpact")
        result["availability_impact"] = cvss.get("availabilityImpact")

    return result


def _extract_affected_products(cve_item: dict) -> list:
    """Extract affected products from CPE configurations."""
    products = []
    configurations = cve_item.get("configurations", [])

    for config in configurations:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable", False):
                    continue
                cpe_uri = match.get("criteria", "")
                parts = cpe_uri.split(":")
                # CPE 2.3 format: cpe:2.3:a:vendor:product:version:...
                if len(parts) >= 6:
                    vendor = parts[3] if parts[3] != "*" else None
                    product = parts[4] if parts[4] != "*" else None
                    version = parts[5] if parts[5] != "*" else None

                    # Build version range string if available
                    ver_start = match.get("versionStartIncluding") or \
                                match.get("versionStartExcluding")
                    ver_end = match.get("versionEndIncluding") or \
                              match.get("versionEndExcluding")
                    if ver_start or ver_end:
                        version = f"{ver_start or '*'} - {ver_end or '*'}"

                    platform = parts[10] if len(parts) > 10 and parts[10] != "*" else None

                    products.append({
                        "vendor": vendor,
                        "product": product,
                        "version": version,
                        "affected_platform": platform,
                    })

    return products


# ═════════════════════════════════════════════════════════════════════════════
# OSINT Source Fetchers
# ═════════════════════════════════════════════════════════════════════════════

def _fetch_cve_org(cve_id: str) -> dict | None:
    """Fetch CVE record from CVE.org (MITRE CVE Services API)."""
    _cveorg_limiter.wait()
    try:
        resp = requests.get(
            f"https://cveawg.mitre.org/api/cve/{cve_id}",
            timeout=15,
        )
        if resp.status_code == 200:
            data = resp.json()
            cna = data.get("containers", {}).get("cna", {})
            result = {
                "source": "CVE.org",
                "title": cna.get("title"),
                "descriptions": [],
                "workarounds": [],
                "solutions": [],
                "credits": [],
                "references": [],
            }
            for desc in cna.get("descriptions", []):
                if desc.get("lang", "").startswith("en"):
                    result["descriptions"].append(desc.get("value", ""))
            for wa in cna.get("workarounds", []):
                if wa.get("lang", "").startswith("en"):
                    result["workarounds"].append(wa.get("value", ""))
            for sol in cna.get("solutions", []):
                if sol.get("lang", "").startswith("en"):
                    result["solutions"].append(sol.get("value", ""))
            for cr in cna.get("credits", []):
                result["credits"].append(cr.get("value", ""))
            for ref in cna.get("references", []):
                result["references"].append({
                    "url": ref.get("url", ""),
                    "tags": ref.get("tags", []),
                })
            return result
        elif resp.status_code == 404:
            return None
        else:
            logger.warning(f"CVE.org returned {resp.status_code} for {cve_id}")
            return None
    except Exception as e:
        logger.warning(f"CVE.org fetch failed for {cve_id}: {e}")
        return None


def _fetch_epss(cve_id: str) -> dict | None:
    """Fetch EPSS score from FIRST.org."""
    _epss_limiter.wait()
    try:
        resp = requests.get(
            f"https://api.first.org/data/v1/epss?cve={cve_id}",
            timeout=15,
        )
        if resp.status_code == 200:
            data = resp.json()
            entries = data.get("data", [])
            if entries:
                entry = entries[0]
                return {
                    "source": "FIRST EPSS",
                    "score": float(entry.get("epss", 0)),
                    "percentile": float(entry.get("percentile", 0)),
                    "date": entry.get("date"),
                }
        return None
    except Exception as e:
        logger.warning(f"EPSS fetch failed for {cve_id}: {e}")
        return None


def _fetch_kev_status(cve_id: str) -> dict | None:
    """Check if CVE is in CISA Known Exploited Vulnerabilities catalog."""
    kev_data = _kev_catalog.get_raw()
    if not kev_data:
        return None

    # Build index on first look-up (cached on the catalog object)
    with _kev_catalog._lock:
        if _kev_catalog._index is None:
            index: dict[str, dict] = {}
            for vuln in kev_data.get("vulnerabilities", []):
                vid = vuln.get("cveID", "")
                if vid:
                    index[vid.upper()] = vuln
            _kev_catalog._index = index

    entry = _kev_catalog._index.get(cve_id.upper())
    if entry:
        return {
            "source": "CISA KEV",
            "listed": True,
            "date_added": entry.get("dateAdded"),
            "due_date": entry.get("dueDate"),
            "required_action": entry.get("requiredAction"),
            "ransomware_use": entry.get("knownRansomwareCampaignUse"),
            "vendor_project": entry.get("vendorProject"),
            "product": entry.get("product"),
            "vulnerability_name": entry.get("vulnerabilityName"),
            "notes": entry.get("notes"),
        }
    return {"source": "CISA KEV", "listed": False}


def _fetch_osv(cve_id: str) -> dict | None:
    """Fetch vulnerability data from OSV.dev."""
    _osv_limiter.wait()
    try:
        resp = requests.get(
            f"https://api.osv.dev/v1/vulns/{cve_id}",
            timeout=15,
        )
        if resp.status_code == 200:
            data = resp.json()
            affected = []
            for aff in data.get("affected", []):
                pkg = aff.get("package", {})
                affected.append({
                    "ecosystem": pkg.get("ecosystem", ""),
                    "name": pkg.get("name", ""),
                    "versions": aff.get("versions", [])[:20],
                    "ranges": [
                        {
                            "type": r.get("type"),
                            "events": r.get("events", []),
                        }
                        for r in aff.get("ranges", [])
                    ],
                })
            return {
                "source": "OSV.dev",
                "id": data.get("id"),
                "summary": data.get("summary"),
                "details": (data.get("details") or "")[:2000],
                "affected_packages": affected,
                "severity": data.get("severity", []),
                "database_specific": data.get("database_specific"),
            }
        elif resp.status_code == 404:
            return None
        else:
            return None
    except Exception as e:
        logger.warning(f"OSV fetch failed for {cve_id}: {e}")
        return None


def _extract_exploit_refs(reference_urls: list) -> dict:
    """Extract exploit-related references from NVD reference URLs."""
    exploit_sources = []
    exploit_tags = {"Exploit", "Third Party Advisory"}
    exploit_domains = {
        "exploit-db.com", "packetstormsecurity.com",
        "github.com/advisories", "seclists.org",
        "rapid7.com/db",
    }

    for ref in (reference_urls or []):
        url = ref.get("url", "") if isinstance(ref, dict) else str(ref)
        tags = ref.get("tags", []) if isinstance(ref, dict) else []

        is_exploit = bool(set(tags) & exploit_tags)
        if not is_exploit:
            for domain in exploit_domains:
                if domain in url.lower():
                    is_exploit = True
                    break

        if is_exploit:
            exploit_sources.append({"url": url, "tags": tags})

    return {
        "source": "NVD References",
        "exploit_available": len(exploit_sources) > 0,
        "exploit_sources": exploit_sources,
    }


def _build_attack_mappings_for_cwe(cwe_id: str | None) -> list[dict]:
    """Return ATT&CK technique mappings for the given CWE ID."""
    if not cwe_id:
        return []
    index = _get_attack_index()
    return index.get(cwe_id, [])


# ═════════════════════════════════════════════════════════════════════════════
# OSINT Enrichment Orchestrator
# ═════════════════════════════════════════════════════════════════════════════

def _enrich_single_cve(cve_id: str, nvd_data: dict) -> dict:
    """
    Enrich a single CVE from all OSINT sources **in parallel**.
    Returns a dict keyed by source name → source result.
    """
    cwe_id = nvd_data.get("cwe_id") if isinstance(nvd_data, dict) else None
    ref_urls = nvd_data.get("reference_urls", []) if isinstance(nvd_data, dict) else []

    tasks = {
        "cve_org":  lambda: _fetch_cve_org(cve_id),
        "epss":     lambda: _fetch_epss(cve_id),
        "kev":      lambda: _fetch_kev_status(cve_id),
        "osv":      lambda: _fetch_osv(cve_id),
        "exploits": lambda: _extract_exploit_refs(ref_urls),
        "attack":   lambda: _build_attack_mappings_for_cwe(cwe_id),
    }

    results: dict = {}
    with ThreadPoolExecutor(max_workers=6, thread_name_prefix="osint") as pool:
        futures = {pool.submit(fn): name for name, fn in tasks.items()}
        for future in as_completed(futures):
            name = futures[future]
            try:
                results[name] = future.result()
            except Exception as e:
                logger.warning(f"OSINT source '{name}' failed for {cve_id}: {e}")
                results[name] = None

    return results


def _build_analysis_from_osint(cve_id: str, nvd_data: dict,
                               osint: dict) -> dict:
    """
    Build an analysis dict compatible with ``db_manager.save_cve_analysis()``.

    Must produce the same top-level keys as the old ChatGPT parser so the
    existing DB method and frontend rendering work without changes::

        title, exploitation, mitigations, detection_recommendations,
        vulnerability_walkthrough, references, mitre_attack_mapping
    """
    # ── Title ────────────────────────────────────────────────────────────
    desc = nvd_data.get("description", "") if isinstance(nvd_data, dict) else ""
    cve_org = osint.get("cve_org") or {}
    title = cve_org.get("title") or ""
    if not title:
        snippet = desc[:120].rstrip(".")
        title = f"{snippet}..." if len(desc) > 120 else desc
    title = f"{cve_id} — {title}" if title else cve_id

    # ── Exploitation Info ────────────────────────────────────────────────
    kev = osint.get("kev") or {}
    epss = osint.get("epss") or {}
    exploits = osint.get("exploits") or {}

    exploitation = {
        "known_exploited": kev.get("listed", False),
        "exploit_available": exploits.get("exploit_available", False),
        "exploit_sources": exploits.get("exploit_sources", []),
        # EPSS fields (new)
        "epss_score": epss.get("score"),
        "epss_percentile": epss.get("percentile"),
        "epss_date": epss.get("date"),
        # KEV detail fields (new)
        "kev_date_added": kev.get("date_added"),
        "kev_due_date": kev.get("due_date"),
        "kev_required_action": kev.get("required_action"),
        "kev_ransomware_use": kev.get("ransomware_use"),
        "kev_vendor_project": kev.get("vendor_project"),
        "kev_product": kev.get("product"),
        "kev_vulnerability_name": kev.get("vulnerability_name"),
    }

    # ── Mitigations ──────────────────────────────────────────────────────
    mitigations = []
    if kev.get("required_action"):
        mitigations.append(f"CISA KEV Required Action: {kev['required_action']}")
    for wa in cve_org.get("workarounds", []):
        mitigations.append(f"Workaround: {wa}")
    for sol in cve_org.get("solutions", []):
        mitigations.append(f"Solution: {sol}")

    # ── Detection Recommendations ────────────────────────────────────────
    detection: list[str] = []
    attack_mappings = osint.get("attack") or []
    if isinstance(attack_mappings, list):
        for mapping in attack_mappings:
            tid = mapping.get("technique_id", "")
            tname = mapping.get("technique_name", "")
            url = f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"
            detection.append(f"Monitor for {tname} ({tid}) — see {url}")

    # ── Vulnerability Walkthrough ────────────────────────────────────────
    walkthrough: list[str] = []
    if desc:
        walkthrough.append(f"Vulnerability Description: {desc}")
    for d in cve_org.get("descriptions", []):
        if d and d != desc:
            walkthrough.append(f"CVE.org Description: {d}")
    osv = osint.get("osv") or {}
    if osv.get("summary"):
        walkthrough.append(f"OSV Summary: {osv['summary']}")
    if osv.get("affected_packages"):
        pkg_list = ", ".join(
            f"{p['ecosystem']}/{p['name']}"
            for p in osv["affected_packages"][:10]
        )
        walkthrough.append(f"Affected Open-Source Packages: {pkg_list}")

    # ── References ───────────────────────────────────────────────────────
    references: list[dict] = []
    for ref in cve_org.get("references", []):
        references.append({"url": ref.get("url", ""), "source": "CVE.org"})
    if epss.get("score") is not None:
        references.append({
            "url": f"https://api.first.org/data/v1/epss?cve={cve_id}",
            "source": "FIRST EPSS",
        })
    if kev.get("listed"):
        references.append({
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "source": "CISA KEV",
        })
    if osv.get("id"):
        references.append({
            "url": f"https://osv.dev/vulnerability/{osv['id']}",
            "source": "OSV.dev",
        })

    # ── MITRE ATT&CK Mapping ────────────────────────────────────────────
    mitre_mappings: list[dict] = []
    if isinstance(attack_mappings, list):
        for m in attack_mappings:
            mitre_mappings.append({
                "tactic_id": m.get("tactic_id", ""),
                "tactic_name": m.get("tactic_name", "Unknown"),
                "technique_id": m.get("technique_id", ""),
                "technique_name": m.get("technique_name", ""),
                "justification": m.get("justification", ""),
            })

    return {
        "title": title,
        "exploitation": exploitation,
        "mitigations": mitigations,
        "detection_recommendations": detection,
        "vulnerability_walkthrough": walkthrough,
        "references": references,
        "mitre_attack_mapping": mitre_mappings,
        # Raw OSINT data for debugging / future use (stored in chatgpt_raw)
        "_osint_sources": {
            "cve_org": cve_org or None,
            "epss": epss or None,
            "kev": kev or None,
            "osv": osv or None,
            "exploits": exploits or None,
        },
    }


# ═════════════════════════════════════════════════════════════════════════════
# Generators  (public API consumed by Engine nodes)
# ═════════════════════════════════════════════════════════════════════════════

def fetch_nvd_gen(cve_list: list):
    """
    Generator for NVD data fetching phase.

    Yields progress dicts after each CVE is processed::

        {
            "nvd_data_fetcher": "running" | "completed",
            "nvd_data_fetcher_done": "n/m",
            "nvd_results": {cve_id: parsed_data, ...},
        }

    The last yielded dict contains the final nvd_results.

    Args:
        cve_list: List of CVE ID strings.
    """
    if not cve_list:
        yield {
            "nvd_data_fetcher": "completed",
            "nvd_data_fetcher_done": "0/0",
            "nvd_results": {},
        }
        return

    total = len(cve_list)
    yield {
        "nvd_data_fetcher": "running",
        "nvd_data_fetcher_done": f"0/{total}",
        "nvd_results": {},
    }

    db = DBManager()
    db.init_tables()
    nvd_results = {}

    print(f"\n{'─' * 60}")
    print(f"  Phase 1: Fetching NVD Data")
    print(f"{'─' * 60}")

    for i, cve_id in enumerate(cve_list, 1):
        try:
            from engine_progress import is_cancelled
            if is_cancelled():
                raise InterruptedError("Engine cancelled by user")
        except ImportError:
            pass

        cve_id = cve_id.strip().upper()
        print(f"\n  [{i}/{total}] {cve_id}")

        # Check if already in DB
        if db.check_cve_exists(cve_id):
            print(f"  [=] Already in database, fetching stored data...")
            existing = db.get_cve_detail(cve_id)
            if existing:
                nvd_results[cve_id] = existing
                yield {
                    "nvd_data_fetcher": "running",
                    "nvd_data_fetcher_done": f"{i}/{total}",
                    "nvd_results": nvd_results,
                }
                continue

        # Fetch from NVD
        nvd_data = fetch_nvd_data(cve_id)
        if nvd_data:
            db.save_cve_nvd_data(cve_id, nvd_data)
            nvd_results[cve_id] = nvd_data
        else:
            print(f"  [!] Could not fetch NVD data for {cve_id}, skipping.")

        yield {
            "nvd_data_fetcher": "running",
            "nvd_data_fetcher_done": f"{i}/{total}",
            "nvd_results": nvd_results,
        }

    print(f"\n  NVD: {len(nvd_results)}/{total} CVEs fetched successfully.")
    db.close()

    yield {
        "nvd_data_fetcher": "completed",
        "nvd_data_fetcher_done": f"{total}/{total}",
        "nvd_results": nvd_results,
    }


def enrich_osint_gen(cve_list: list, nvd_results: dict):
    """
    Generator for OSINT enrichment phase (replaces enrich_gpt_gen).

    Fetches data from CVE.org, FIRST EPSS, CISA KEV, OSV.dev,
    Exploit-DB references, and MITRE ATT&CK STIX — all in parallel
    per CVE — then saves structured analysis to the database.

    Yields progress dicts after each CVE is processed::

        {
            "cve_mapper_osint": "running" | "completed",
            "cve_mapper_osint_done": "n/m",
        }

    Args:
        cve_list:    List of CVE IDs needing OSINT analysis.
        nvd_results: Dict of {cve_id: nvd_data} from fetch_nvd_gen.
    """
    if not cve_list:
        yield {
            "cve_mapper_osint": "completed",
            "cve_mapper_osint_done": "0/0",
        }
        return

    total = len(cve_list)
    yield {
        "cve_mapper_osint": "running",
        "cve_mapper_osint_done": f"0/{total}",
    }

    print(f"\n{'─' * 60}")
    print(f"  Phase 2: OSINT Enrichment ({total} CVEs)")
    print(f"  Sources: CVE.org, EPSS, CISA KEV, OSV.dev, Exploit-DB, ATT&CK STIX")
    print(f"{'─' * 60}")

    db = DBManager()
    db.init_tables()
    completed = 0

    for i, cve_id in enumerate(cve_list, 1):
        # ── Cancellation check ───────────────────────────────────────────
        try:
            from engine_progress import is_cancelled
            if is_cancelled():
                raise InterruptedError("Engine cancelled by user")
        except ImportError:
            pass

        cve_id = cve_id.strip().upper()
        print(f"\n  [{i}/{total}] {cve_id}")

        nvd_data = nvd_results.get(cve_id)
        if not nvd_data:
            print(f"  [!] No NVD data available, skipping OSINT enrichment.")
            yield {
                "cve_mapper_osint": "running",
                "cve_mapper_osint_done": f"{i}/{total}",
            }
            continue

        # ── Fetch from all OSINT sources in parallel ─────────────────────
        print(f"    Querying 6 OSINT sources in parallel...")
        osint = _enrich_single_cve(cve_id, nvd_data)

        # ── Build analysis structure ─────────────────────────────────────
        analysis = _build_analysis_from_osint(cve_id, nvd_data, osint)

        # ── Save to database ─────────────────────────────────────────────
        db.save_cve_analysis(cve_id, analysis)

        # ── Update EPSS / KEV first-class fields in cve_details ──────────
        epss = osint.get("epss") or {}
        kev = osint.get("kev") or {}
        try:
            db.update_cve_osint_fields(
                cve_id,
                epss_score=epss.get("score"),
                epss_percentile=epss.get("percentile"),
                kev_listed=kev.get("listed", False),
            )
        except Exception as e:
            logger.warning(f"Could not update OSINT fields for {cve_id}: {e}")

        completed += 1
        mitre_count = len(analysis.get("mitre_attack_mapping", []))
        src_count = sum(1 for v in osint.values() if v)
        kev_str = " | KEV ✓" if kev.get("listed") else ""
        epss_str = f" | EPSS {epss.get('score', 0):.3f}" if epss.get("score") else ""
        print(f"    [+] Enriched: {src_count} sources, "
              f"{mitre_count} MITRE mappings{kev_str}{epss_str}")

        yield {
            "cve_mapper_osint": "running",
            "cve_mapper_osint_done": f"{i}/{total}",
        }

    print(f"\n  OSINT Enrichment: {completed}/{total} CVEs enriched successfully.")
    db.close()

    yield {
        "cve_mapper_osint": "completed",
        "cve_mapper_osint_done": f"{total}/{total}",
    }


# ═════════════════════════════════════════════════════════════════════════════
# Pipeline & CLI Entry Point
# ═════════════════════════════════════════════════════════════════════════════

def run_pipeline(cve_list: list):
    """
    Main CVE mapping pipeline:
      1. Fetch NVD data for each CVE
      2. Enrich with OSINT sources (parallel per CVE)
      3. Save everything to database
    """
    print(f"\n{'=' * 60}")
    print(f"  CVE Mapper Pipeline")
    print(f"{'=' * 60}")
    print(f"  CVEs to process:  {len(cve_list)}")
    print(f"  NVD API key:      {'configured' if NVD_API_KEY else 'NOT SET (slower)'}")
    print(f"  OSINT sources:    CVE.org, EPSS, CISA KEV, OSV.dev, Exploit-DB, ATT&CK")
    print(f"{'=' * 60}\n")

    # Phase 1: NVD fetch
    nvd_progress = None
    for nvd_progress in fetch_nvd_gen(cve_list):
        pass
    nvd_results = nvd_progress.get("nvd_results", {}) if nvd_progress else {}

    if not nvd_results:
        print("\n[!] No NVD data fetched. Nothing to enrich.")
        return

    # Filter out CVEs that already have analysis
    db = DBManager()
    db.init_tables()
    cves_needing_analysis = []
    for cve_id in nvd_results:
        if db.check_cve_analysis_exists(cve_id):
            print(f"  [=] {cve_id}: Analysis already exists, skipping.")
        else:
            cves_needing_analysis.append(cve_id)
    db.close()

    if not cves_needing_analysis:
        print("\n  All CVEs already have OSINT analysis. Nothing to do.")
        return

    # Phase 2: OSINT enrichment
    for osint_progress in enrich_osint_gen(cves_needing_analysis, nvd_results):
        pass

    # Final summary
    print(f"\n{'=' * 60}")
    print(f"  CVE Mapper — Complete")
    print(f"{'=' * 60}")


def main():
    if len(sys.argv) >= 2:
        # CLI mode: python cve_mapper.py CVE-2024-1234,CVE-2024-5678
        raw = sys.argv[1]
    else:
        # Interactive mode: prompt user for CVE list
        print("\n" + "=" * 60)
        print("  CVE Mapper — Enter CVE IDs")
        print("=" * 60)
        print("  Separate with spaces or commas.")
        print("  Example: CVE-2020-17144 CVE-2021-45046\n")
        raw = input("  > ").strip()
        if not raw:
            print("[-] No CVEs provided. Exiting.")
            sys.exit(1)

    # Parse CVE list — support both comma and space separators
    cve_list = [c.strip() for c in raw.replace(",", " ").split() if c.strip()]

    if not cve_list:
        print("[-] No CVEs provided. Exiting.")
        sys.exit(1)

    # Validate CVE format
    cve_pattern = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
    invalid = [c for c in cve_list if not cve_pattern.match(c)]
    if invalid:
        print(f"[!] Invalid CVE format: {', '.join(invalid)}")
        print("    Expected format: CVE-YYYY-NNNNN")
        sys.exit(1)

    # Normalize to uppercase
    cve_list = [c.upper() for c in cve_list]

    # Remove duplicates while preserving order
    seen = set()
    unique_cves = []
    for c in cve_list:
        if c not in seen:
            seen.add(c)
            unique_cves.append(c)

    run_pipeline(unique_cves)


if __name__ == "__main__":
    main()
