import os
import json
import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Any, List, Optional

import httpx

logger = logging.getLogger(__name__)

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

ROOT = Path(os.getenv("PROJECT_ROOT", Path(__file__).resolve().parents[2]))
CACHE_DIR = ROOT / "data" / "cve_cache"
CACHE_DIR.mkdir(parents=True, exist_ok=True)

BACKEND_INGEST_URL = os.getenv("VULNNARRATOR_INGEST_URL", "http://127.0.0.1:8000/v1/findings/ingest")

HEADERS = {
    "User-Agent": "VulnNarrator-Research/1.0 (contact: example@example.com)"
}


def _now():
    return datetime.utcnow().isoformat() + "Z"


async def fetch_nvd(client: httpx.AsyncClient, params: dict) -> Optional[Dict]:
    try:
        r = await client.get(NVD_API, params=params, headers=HEADERS, timeout=60)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        logger.error("NVD API error: %s", e)
        return None


def normalize_cve(cve: Dict[str, Any]) -> Dict[str, Any]:
    """
    Convert NVD v2.0 CVE format → VulnNarrator normalized format.
    """
    cve_id = cve.get("id")
    descriptions = cve.get("descriptions", [])
    desc = next((d["value"] for d in descriptions if d["lang"] == "en"), "")

    metrics = cve.get("metrics", {})
    cvss_v3 = None

    if "cvssMetricV31" in metrics:
        cvss_v3 = metrics["cvssMetricV31"][0].get("cvssData")

    references = []
    for ref in cve.get("references", []):
        references.append({"url": ref.get("url"), "tags": ref.get("tags")})

    return {
        "cve_id": cve_id,
        "description": desc,
        "cvss_v3": cvss_v3,
        "published": cve.get("published"),
        "lastModified": cve.get("lastModified"),
        "references": references,
        "raw": cve,
        "ingested_at": _now()
    }


async def push_to_backend(client, finding):
    try:
        r = await client.post(BACKEND_INGEST_URL, json=finding)
        r.raise_for_status()
        return True
    except:
        return False


async def ingest_recent_and_modified():
    timeout = httpx.Timeout(60)
    async with httpx.AsyncClient(timeout=timeout) as client:

        # last 24 hours of CVEs
        now = datetime.utcnow()
        yesterday = now - timedelta(days=1)

        params = {
            "pubStartDate": yesterday.isoformat() + "Z",
            "pubEndDate": now.isoformat() + "Z",
            "resultsPerPage": 2000
        }

        logger.info("Fetching recent CVEs from NVD API…")
        recent = await fetch_nvd(client, params)
        recent_items = recent.get("vulnerabilities", []) if recent else []

        logger.info("Fetched %d recent CVEs", len(recent_items))

        # modified CVEs from last day
        mod_params = {
            "lastModStartDate": yesterday.isoformat() + "Z",
            "lastModEndDate": now.isoformat() + "Z",
            "resultsPerPage": 2000
        }

        logger.info("Fetching modified CVEs…")
        modified = await fetch_nvd(client, mod_params)
        modified_items = modified.get("vulnerabilities", []) if modified else []

        logger.info("Fetched %d modified CVEs", len(modified_items))

        # Normalize both lists
        combined = recent_items + modified_items
        findings = [normalize_cve(v["cve"]) for v in combined]

        logger.info("Normalized %d CVEs", len(findings))

        # Cache as ndjson
        out = CACHE_DIR / f"nvd_{datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')}.ndjson"
        with out.open("w") as f:
            for entry in findings:
                f.write(json.dumps(entry) + "\n")

        # Push to backend
        success = 0
        for fnd in findings:
            if await push_to_backend(client, fnd):
                success += 1

        logger.info("Pushed %d/%d CVEs to backend", success, len(findings))
