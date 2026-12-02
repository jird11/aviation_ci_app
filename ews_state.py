"""Shared application dependencies, models, and process-local runtime state."""

# Standard library and third-party re-exports shared across backend modules.
import logging
import os
import re
import threading
from logging.handlers import RotatingFileHandler
from typing import Any, Dict

from fastapi import FastAPI

# Internal agent, task, and OSINT tool re-exports (kept stable for downstream imports).
from tools import (
    AEROSPACE_SUPPLIER_REGISTRY, SOURCE_REGISTRY,
)

# Stable artifact paths and workspace initialization.
LOG_FILE, PENDING_FILE, FINAL_FILE = "ews_system.log", "pending_dashboard_data.json", "dashboard_data.json"
HISTORICAL_CSV, SQLITE_DB, RUNS_DIR = "historical_threats_archive.csv", "ews_intelligence.db", "runs"
os.makedirs(RUNS_DIR, exist_ok=True)

# Configure rotating file + console logging and initialize the shared FastAPI app.
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[RotatingFileHandler(LOG_FILE, maxBytes=5_000_000, backupCount=5, encoding="utf-8"),
              logging.StreamHandler()],
)
logger = logging.getLogger(__name__)
app = FastAPI(title="Aerospace EWS API")

# In-process thread synchronization locks and pipeline worker state.
PIPELINE_LOCK, DB_LOCK = threading.Lock(), threading.Lock()
PIPELINE_STATE: Dict[str, Any] = {
    "running": False, "cancel_requested": False, "last_status": "idle",
    "current_run_id": None, "last_run_id": None, "state": "IDLE", "last_error": None,
}


def recover_pipeline_state(
        run_id: str | None, *, error: Exception | str | None = None, outcome: str = "idle",
) -> bool:
    """Release a finished/failed run without resetting a newer active run.

    Call outside an already-held PIPELINE_LOCK. Returns False for a stale run ID.
    """
    with PIPELINE_LOCK:
        if PIPELINE_STATE.get("current_run_id") != run_id:
            return False
        failed = error is not None
        PIPELINE_STATE.update(
            running=False, cancel_requested=False, current_run_id=None, last_run_id=run_id,
            state="FAILED" if failed else "IDLE", last_status="failed" if failed else outcome,
            last_error=str(error) if failed else None,
        )
        return True


from aero_ews.collection.connectors_registry import (
    UNVERIFIED_SOCIAL_VIDEO_DOMAINS as _UNVERIFIED_SOCIAL_VIDEO_DOMAINS,
    get_airshow_domains,
    get_primary_company_domains,
)
from aero_ews.domain.authority_registry import REGULATOR_DOMAINS

# Controlled trust-domain sets derived dynamically from registries.
OFFICIAL_HIGH_TRUST_DOMAINS = (
        set(REGULATOR_DOMAINS)
        | get_primary_company_domains(AEROSPACE_SUPPLIER_REGISTRY)
        | get_airshow_domains()
        | {
            str(cfg["domain"]).lower().removeprefix("www.")
            for cfg in SOURCE_REGISTRY.values()
            if isinstance(cfg, dict) and cfg.get("origin") == "PRIMARY" and cfg.get("verified_domain") and cfg.get(
        "domain")
        }
)
UNVERIFIED_SOCIAL_VIDEO_DOMAINS = set(_UNVERIFIED_SOCIAL_VIDEO_DOMAINS)
SPECULATIVE_DISINFO_MARKERS = re.compile(
    r"\b(?:speculat\w*|rumor\w*|rumour\w*|unconfirmed|alleged\w*|conspirac\w*|"
    r"unverified|transcript unavailable|no transcript|missing evidence)\b", re.I,
)
CONTRADICTION_MARKERS = re.compile(
    r"\b(?:denied|false|debunked|hoax|no evidence of|contrary to|retracted)\b", re.I,
)
