"""Lightweight read-only FastAPI demo server for Vercel deployment."""

import csv
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(title="AERO_EWS Online Demo")

static_dir = BASE_DIR / "static"
if static_dir.is_dir():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

DEMO_READONLY_MSG = (
    "Online read-only demo on Vercel: live OSINT scans, CrewAI agents, "
    "and HITL persistence run locally with API keys."
)

STRATEGIC_KIQ_CATALOG = [
    {
        "kiq_id": "KIQ_1_1",
        "kit_title": "Supply Chain",
        "question": "Which aircraft manufacturers or aerospace suppliers are experiencing production disruptions, bottlenecks, or delivery delays?",
        "monitored_entities": ["Airbus", "Boeing", "Spirit AeroSystems"],
        "time_scope": "30d",
    },
    {
        "kiq_id": "KIQ_1_2",
        "kit_title": "Supply Chain",
        "question": "Are there shortages, capacity constraints, or stability risks affecting critical aerospace components, raw materials, or suppliers?",
        "monitored_entities": ["Pratt & Whitney", "Safran", "GE Aerospace"],
        "time_scope": "90d",
    },
    {
        "kiq_id": "KIQ_2_1",
        "kit_title": "Competitive Dynamics",
        "question": "What major program milestones, new products, partnerships, or restructurings are underway in the market?",
        "monitored_entities": ["Airbus", "Boeing", "COMAC", "Embraer"],
        "time_scope": "14d",
    },
    {
        "kiq_id": "KIQ_2_2",
        "kit_title": "Competitive Dynamics",
        "question": "What significant aircraft or propulsion orders, contract awards, modifications, or cancellations have been announced?",
        "monitored_entities": ["Airbus", "Boeing", "Embraer"],
        "time_scope": "14d",
    },
    {
        "kiq_id": "KIQ_3_1",
        "kit_title": "Regulation & Safety",
        "question": "How are regulatory decisions, certification milestones, airworthiness actions, or safety mandates affecting aircraft and propulsion programs?",
        "monitored_entities": ["FAA", "EASA", "Boeing", "Airbus"],
        "time_scope": "365d",
    },
    {
        "kiq_id": "KIQ_3_2",
        "kit_title": "Technology & Sustainability",
        "question": "What new propulsion, avionics, manufacturing, or SAF trends are shaping industry requirements?",
        "monitored_entities": ["Airbus", "EASA", "IATA"],
        "time_scope": "365d",
    },
]


def _find_demo_report_path() -> Optional[Path]:
    candidates = [
        BASE_DIR / "demo_data" / "dashboard_data.json",
        BASE_DIR / "pending_dashboard_data.json",
        BASE_DIR / "dashboard_data.json",
    ]
    for path in candidates:
        if path.is_file():
            return path
    demo_dir = BASE_DIR / "demo_data"
    if demo_dir.is_dir():
        for path in sorted(demo_dir.glob("*.json")):
            if "audit" not in path.name.lower():
                return path
    return None


def _load_demo_report() -> Optional[Dict[str, Any]]:
    path = _find_demo_report_path()
    if not path:
        return None
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def _source_statuses(report: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    statuses: Dict[str, Dict[str, Any]] = {}
    for name, rec in (report.get("connector_status") or {}).items():
        if isinstance(rec, dict):
            sid = rec.get("source_id") or name
            statuses[sid] = {
                "source_id": sid,
                "name": name,
                "operational_status": rec.get("operational_status") or "OK",
                "search_outcome": rec.get("last_search_outcome") or "COMPLETED",
                "http_requests": rec.get("http_requests", 0),
                "http_status_counts": rec.get("http_status_counts") or {},
                "found_count": rec.get("found_count", 0),
                "accepted_count": rec.get("accepted_count", 0),
                "errors": rec.get("errors") or [],
            }
    return statuses


def _load_filter_audit(run_id: Optional[str]) -> List[Dict[str, Any]]:
    audit_json = BASE_DIR / "demo_data" / "semantic_filter_audit.json"
    if audit_json.is_file():
        with audit_json.open("r", encoding="utf-8") as f:
            raw = json.load(f)
        docs = raw.get("documents", []) if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
        if docs:
            return docs

    csv_path = BASE_DIR / "thesis_eval_results" / "04_fr03_filter_audit.csv"
    if not csv_path.is_file():
        return []

    rows: List[Dict[str, Any]] = []
    with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            if run_id and row.get("run_id") != run_id:
                continue
            rows.append({
                "run_id": row.get("run_id", ""),
                "doc_id": row.get("doc_id", ""),
                "source_id": row.get("source_id", ""),
                "title": row.get("title", ""),
                "url": row.get("url", ""),
                "filter_stage": row.get("filter_stage", ""),
                "is_accepted": int(row.get("fr03_accepted_0_1") or 0),
                "signal_type": row.get("signal_type", ""),
                "decision_rationale": row.get("decision_rationale", ""),
            })
    return rows


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return Response(status_code=204)


@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    index_path = BASE_DIR / "index.html"
    if not index_path.is_file():
        raise HTTPException(status_code=404, detail="index.html not found")
    return index_path.read_text(encoding="utf-8")


@app.get("/api/architecture.puml", response_class=PlainTextResponse)
def serve_architecture():
    puml_path = BASE_DIR / "architecture.puml"
    if not puml_path.is_file():
        raise HTTPException(status_code=404, detail="architecture.puml not found")
    return puml_path.read_text(encoding="utf-8")


@app.get("/dashboard_data.json")
def serve_data():
    data = _load_demo_report()
    if not data:
        return {
            "report_id": "NONE",
            "run_id": "NONE",
            "version": 1,
            "outcome_status": "IDLE",
            "executive_summary": "No demo report found in demo_data/dashboard_data.json.",
            "qa_audit_summary": "Online demo mode.",
            "hitl_status": "IDLE",
            "threats": [],
            "action_plan": [],
            "kiq_answers": [],
            "run_metadata": None,
            "comparison_summary": None,
            "connector_status": {},
            "source_operational_statuses": {},
            "run_state": {"pipeline_running": False, "pipeline_state": "IDLE"},
        }

    run_id = data.get("run_id") or (data.get("run_metadata") or {}).get("run_id")
    data["source_operational_statuses"] = _source_statuses(data)
    data["run_state"] = {
        "active_run_id": run_id,
        "report_run_id": run_id,
        "pipeline_running": False,
        "pipeline_state": "IDLE",
        "report_processing_status": (data.get("run_metadata") or {}).get("processing_status", "COMPLETED"),
        "analytical_outcome": data.get("outcome_status", "COMPLETED"),
        "report_is_active_run": True,
    }
    return JSONResponse(content=data)


@app.get("/api/kiq-catalog")
def get_kiq_catalog():
    return {"catalog": STRATEGIC_KIQ_CATALOG, "suppliers": {}, "sources": []}


@app.get("/api/source-status")
def get_source_status():
    report = _load_demo_report() or {}
    return {
        "report_id": report.get("report_id"),
        "run_id": report.get("run_id"),
        "outcome_status": report.get("outcome_status", "COMPLETED"),
        "sources": _source_statuses(report),
    }


@app.get("/api/review-queue")
def get_review_queue():
    return {"threat_approvals": [], "analyst_reviews": [], "operational_notices": []}


@app.get("/api/filter-audit")
def get_filter_audit(run_id: Optional[str] = Query(default=None)):
    if not run_id:
        report = _load_demo_report() or {}
        run_id = report.get("run_id") or (report.get("run_metadata") or {}).get("run_id")
    docs = _load_filter_audit(run_id)
    return {
        "total_logged": len(docs),
        "accepted_count": sum(1 for d in docs if int(d.get("is_accepted") or 0) == 1),
        "rejected_count": sum(1 for d in docs if int(d.get("is_accepted") or 0) == 0),
        "documents": docs,
        "collection_exclusions": [],
    }


@app.get("/logs")
def get_logs():
    report = _load_demo_report() or {}
    run_id = report.get("run_id") or (report.get("run_metadata") or {}).get("run_id")
    return JSONResponse(content={
        "logs": [
            "[VERCEL DEMO] Read-only showcase instance of aviation_ci_app.",
            f"[VERCEL DEMO] Active evaluation snapshot: {run_id or 'NONE'}",
            "[VERCEL DEMO] Live OSINT collection and HITL persistence run locally.",
        ],
        "running": False,
        "last_status": "DEMO_SNAPSHOT",
        "state": "IDLE",
        "current_run_id": run_id,
    })


@app.get("/api/agent-feedback")
def list_agent_feedback():
    return {"items": []}


@app.post("/cancel-ews")
def cancel_ews():
    return {"status": "not_running"}


@app.post("/run-ews")
@app.post("/approve-ews")
@app.post("/api/analyst-feedback")
@app.post("/api/targeted-kiq-scan")
@app.post("/api/agent-feedback")
@app.delete("/api/agent-feedback/{feedback_id}")
def demo_readonly_mutation(feedback_id: Optional[str] = None):
    raise HTTPException(status_code=403, detail=DEMO_READONLY_MSG)