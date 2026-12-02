# Aero_EWS 2.0

**Hybrid multi-agent Competitive Intelligence and Early Warning System for the aerospace industry**

Aero_EWS 2.0 is a local, request-driven research prototype accompanying the master's thesis *Využití metod Competitive Intelligence s prvky automatizovaného monitorování v leteckém průmyslu*. It supports analysts in collecting and assessing publicly accessible aerospace information. It is a run-based decision-support application; it is **not** a continuously running market-monitoring service and does not predict events automatically between user-initiated runs.

The application combines KIT-to-KIQ planning, budgeted OSINT acquisition, two-stage document filtering (FR03), structured analysis, deterministic risk scoring, evidence validation (Harness), runtime KIQ assessment, SQLite persistence and Human-in-the-Loop (HITL) review.

## Architecture

### Agent roles

The Python implementation defines five separate agent roles in `agents.py`:

1. **Planner** (`create_planner_agent`) – converts the user's Key Intelligence Topic (KIT) into a structured `KIQPlan`.
2. **Planning & Acquisition** (`create_planning_and_acquisition_agent`) – selects and invokes acquisition tools under an `AcquisitionBudget`.
3. **Risk Analyst** (`create_risk_analyst_agent`) – analyses FR03-accepted documents in bounded batches and produces structured candidate assessments.
4. **QA** (`create_quality_assurance_agent`) – performs a separate quality-control pass over the analytical output.
5. **Editor** (`create_editor_agent`) – prepares the management narrative and proposed actions.

The dashboard's decision trace aggregates Planner and Planning & Acquisition into one logical phase. Therefore, the UI can show four summary phases even though the code constructs five agent roles. Agent execution order and data hand-offs are controlled by the Python pipeline; CrewAI task delegation is disabled in the agent configuration.

### Processing flow

```text
User KIT and scope
       |
       v
Planner -> KIQPlan -> Planning & Acquisition Agent
                         |
                         v
             Budgeted acquisition tools
                         |
                         v
            Source documents (DOC_ID)
                         |
                         v
                   FR03 filter
                         |
                         v
               Risk Analyst batches
                         |
                         v
                    QA Agent
                         |
                         v
                   Editor Agent
                         |
                         v
      Deterministic scoring, Harness and KIQ
                         |
                         v
              SQLite + pending report
                         |
                         v
                    HITL review
                    /        \
             approved      rejected/waiting
                 |
                 v
       Published dashboard and archive
```

The exact order of individual deterministic reconciliation and reporting operations is implemented in `ews_pipeline.py`; the diagram is a logical overview, not a call-level sequence diagram.

### Acquisition tools and limits

`aero_ews/collection/agent_tools.py` defines six acquisition tools:

- `ExaSemanticSearchTool`
- `OfficialRegulatorsSearchTool`
- `CorporateFilingsSearchTool`
- `MediaAndSocialSearchTool`
- `AirshowNewsroomsSearchTool`
- `InspectCollectionCoverageTool`

The default acquisition budget is 10 agent tool calls, up to 4 Exa calls and 180 seconds. These are budget values for the agentic acquisition phase. A subsequent Python coverage-enforcement step may call selected connector groups that the agent did not use; do not interpret the agent budget as a hard cap on every HTTP request performed by the whole run.

### FR03, scoring and evidence controls

- **FR03** (`ews_filtering.py`) has a deterministic first stage and an LLM-based semantic stage, normally processing batches of up to five candidate documents. Semantic decisions receive deterministic post-validation and are recorded in database audit tables and run-specific audit output.
- **Risk scoring** (`aero_ews/intelligence/scoring.py`) aggregates five factors on a 1–5 scale: F1 Impact Severity (0.30), F2 Supplier Criticality (0.20), F3 Substitutability Difficulty (0.15), F4 Propagation Scope (0.15) and F5 Temporal Urgency (0.20). The weighted value is converted to a 1–10 score using `S = clamp(floor(2 * W + 0.5), 1, 10)`. The score represents potential severity; it is not evidence confidence.
- **Harness** (`ews_validation.py`) checks document identity, evidence references, quote support, technical/entity scope and escalation conditions. A high score alone does not establish a confirmed critical alert.
- **KIQ evaluation** (`ews_kiq.py`) distinguishes `ANSWERED`, `PARTIALLY_ANSWERED`, `UNANSWERED` and `NOT_SEARCHED`.

### Reports, replay and follow-up scans

- New reports normally enter `WAITING_FOR_HITL` and are stored as pending output. Publication requires an authorized review decision through `POST /approve-ews`, unless the user explicitly requests auto-approval and every restrictive publish condition is satisfied.
- Replay reuses source documents stored for a prior run. Filtering and downstream analysis are performed again and may invoke the currently configured LLM; replay is therefore not a guarantee of byte-identical or decision-identical reproduction. Replay output is marked `REPLAY_EXPERIMENT_NOT_FOR_PUBLICATION` and is not published to the normal dashboard.
- The optional Keyword Baseline replaces the normal Analyst/QA/Editor analytical synthesis with a deterministic keyword-based report. It does not necessarily remove LLM use from planning, acquisition or semantic filtering, so the UI label “No LLM” should not be read as a guarantee that the entire run makes no LLM calls.
- A Targeted KIQ Scan searches for information missing from an existing report. Its results are proposals (including `PENDING_QA` / `NOT_PERFORMED` claim verification states); the scan does not automatically mutate the original report or promote new evidence to verified status.

## Project structure

| Path | Responsibility |
|---|---|
| `main.py` | Local Uvicorn entry point |
| `ews_api.py`, `ews_models.py` | FastAPI routes and Pydantic request contracts |
| `ews_state.py` | Shared application state, locks, logger and common dependencies |
| `ews_pipeline.py` | Main run orchestration and phase coordination |
| `agents.py`, `tasks.py` | Agent factories, LLM configuration, prompt/task contracts and data models |
| `ews_collection.py`, `tools.py`, `ews_sources_extra.py` | Acquisition orchestration and external source connectors |
| `aero_ews/collection/` | Acquisition tools, Exa connector, source registries and query construction |
| `aero_ews/domain/` | Entity identity and evidence-passage checks |
| `ews_filtering.py` | FR03 document filtering and semantic-filter audit |
| `ews_validation.py`, `ews_evidence_contract.py` | Deterministic evidence and Harness validation |
| `ews_kiq.py`, `ews_query_constraints.py` | KIQ runtime evaluation and query constraints |
| `aero_ews/intelligence/scoring.py` | Deterministic F1–F5 risk score calculation |
| `ews_reporting.py`, `ews_editor_formatter.py` | Report consistency and Editor-output formatting |
| `ews_database.py`, `aero_ews/persistence/schema.py` | SQLite storage, schema and migrations |
| `ews_targeted.py` | Targeted follow-up scan proposals |
| `ews_governance.py`, `ews_alerts.py` | Governance metadata and optional approved-event email alerts |
| `ews_evaluation.py` | Evaluation metrics and collection-mode comparison |
| `index.html`, `static/dashboard.js`, `static/dashboard.css` | Static dashboard UI |
| `architecture.puml` | Simplified PlantUML architecture view (four logical phases) |
| `run_final_thesis_suite.py`, `ews_final_regression.py`, `thesis_test_matrix_25.xlsx` | Local-only thesis evaluation materials; excluded from the planned public source upload |

## Requirements

- Python **3.10 or newer** (the source uses Python 3.10 syntax).
- A valid API key for the LLM provider selected in `.env`.
- `EXA_API_KEY` for Exa acquisition.
- `EWS_CONTACT_EMAIL` for official source requests that require a contact identity, notably SEC EDGAR.
- Network access to the selected external services.
- Chromium installed through Playwright if browser-based airshow collection is used.

Install Python dependencies from the project root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

On systems where browser automation is required, install the Playwright browser separately:

```powershell
python -m playwright install chromium
```

The front end is static HTML/CSS/JavaScript. There is no separate Node.js build step in this archive.

## Configuration

Create a local `.env` file:

```powershell
Copy-Item .env.example .env
```

Then edit `.env`. The sample model IDs use OpenRouter, so configure `OPENROUTER_API_KEY` or change the model IDs to a provider/model for which you have credentials. `EWS_PRIMARY_MODEL`, `EWS_FAST_MODEL` and `EWS_REASONING_MODEL` are configurable independently. In the supplied sample they are all set to the same model. The Editor uses the shared reasoning model; a separate `EWS_EDITOR_MODEL` variable is not read by the current agent factory.

Recommended configuration by feature:

| Variable | Purpose |
|---|---|
| `OPENROUTER_API_KEY` | Required for the sample OpenRouter model IDs |
| `EXA_API_KEY` | Exa Search API acquisition |
| `EWS_CONTACT_EMAIL` | Contact/User-Agent identity for selected official sources, especially SEC |
| `EWS_REVIEW_KEY` | Required for protected review actions; use a unique value of at least 16 characters |
| `NEWS_API_KEY` | Optional NewsAPI connector |
| `YOUTUBE_API_KEY` | Optional YouTube API connector; transcript use is separately gated |
| `BLUESKY_HANDLE`, `BLUESKY_PASSWORD` | Optional Bluesky access |
| `NTSB_API_KEY` | Optional NTSB connector credential |
| `GEMINI_API_KEY` | Optional direct Gemini use, including FR03 only when `EWS_FR03_USE_DIRECT_GEMINI=1` |
| `EWS_TARGETED_SCAN_APPROVAL_KEY` | Separate second-reviewer key for targeted scans when that additional approval is required |

SMTP notifications are disabled by default (`EWS_ALERTS_ENABLED=0`). Enable them only after configuring the SMTP host, port, user, password, sender and recipient. Notifications are subject to approval and event-validation gates.

Several source options are deliberately disabled or restricted by default. Approval flags in `.env` do not establish legal permission by themselves; source use remains subject to the source registry, terms, access restrictions and project governance.

### Important configuration notes

- `EWSRequest.limit` accepts 1–100 through the API, while the dashboard form exposes 1–15.
- The API model defaults to `scope="7d"`; the dashboard form defaults to `30d`.
- QA and Harness are required by the request model and cannot be disabled through the standard API request.
- `EWS_REVIEW_KEY` must not be blank or a placeholder for review operations. Some targeted scans can require a second, different approval key.
- `EWS_YOUTUBE_TRANSCRIPTS_APPROVED` is `0` in the sample and should only be enabled after the applicable source review.
- Do not set internal per-run date/scope override variables globally for ordinary use; submit dates and scope through the request instead.

## Run the application

Start the local server from the project root:

```powershell
python main.py
```

Default dashboard address:

```text
http://127.0.0.1:8000
```

The default host is loopback-only. Changing `EWS_HOST` to a public or LAN interface exposes the service to other machines; do not do so without an appropriate authentication, network and transport-security design.

## Main API routes

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/` | Dashboard |
| `POST` | `/run-ews` | Start an analytical run |
| `POST` | `/cancel-ews` | Request cancellation of the active run |
| `GET` | `/dashboard_data.json` | Current pending or published report data |
| `GET` | `/api/review-queue` | Human-review queue |
| `POST` | `/approve-ews` | Approve or reject a report (review credentials required) |
| `POST` | `/api/analyst-feedback` | Record analyst feedback (review credentials required) |
| `POST` | `/api/targeted-kiq-scan` | Start a targeted follow-up scan |
| `GET` | `/api/filter-audit` | Read FR03 audit information |
| `GET` | `/api/source-status` | Source and connector status |
| `GET` | `/api/kiq-catalog` | KIQ and reference catalog |
| `GET` | `/api/evaluation` | Evaluation metrics |
| `GET` | `/api/evaluation/collection-modes` | Collection-mode comparison |
| `GET` | `/logs` | Operational status and recent log lines |

Review and mutation endpoints use the authorization rules implemented in `ews_api.py` and `ews_targeted.py`. This does not mean every read-only endpoint is authenticated.

## Persistence and generated files

The main SQLite database is `ews_intelligence.db`. The application also creates local runtime artifacts, including:

- `runs/<RUN_ID>/` – per-run working data and audit artifacts;
- `pending_dashboard_data.json` – report awaiting review;
- `dashboard_data.json` – published dashboard snapshot;
- `historical_threats_archive.csv` – published-event archive;
- `ews_system.log` – rotating application log;
- `ews_alert_state.json` – deduplication state for optional SMTP alerts;
- `.aero_ews_cache/` – connector cache data.

These are runtime data, not source files. Do not commit databases, local reports, cache contents, logs or credentials unless a specific sanitized test fixture is intentionally being versioned.

## Evaluation and diagnostics

The development archive may contain the local thesis-evaluation files `run_final_thesis_suite.py`, `ews_final_regression.py` and `thesis_test_matrix_25.xlsx`. They are evaluation materials, not runtime dependencies of the application, and are excluded by `.gitignore` from the planned public source upload. Keep a separate local copy if they are needed for thesis verification.

The evaluation runner uses the local API at `http://127.0.0.1:8000`; start the application before phases that call the server. Its phases include contract checks, the main query scenarios, stability/replay and export. Main evaluation runs can trigger real collection and LLM/API usage, consume external quotas and incur provider costs. Review the selected scenarios, keys and date scopes before starting them.

## Security and known limitations

- The system processes external content and uses LLMs. Prompt-injection markers and source-text sanitization are mitigations, not a guarantee that model output cannot be influenced.
- HTTP controls include public-IP/SSRF checks, bounded requests, source-specific rate limits and selected robots.txt/TDM checks. These controls are applied according to connector paths; they should not be interpreted as a universal legal-compliance certification for every source.
- Basic pattern-based PII redaction is applied to source text. It is not a complete anonymization or GDPR compliance guarantee.
- Availability, rate limits, licensing terms and content completeness depend on external providers. Metadata-only records are not sufficient evidence for technical claims.
- The SQLite database and pipeline state are local to the running process. The application is not a distributed multi-worker service.
- `ews_governance.py` records governance controls and open review obligations; it explicitly does not certify legal or regulatory compliance.
- The included `.env` file from a development machine must never be copied into a public repository or submission archive. If credentials have already been shared in an archive, rotate them at the corresponding providers; `.gitignore` does not remove a file that was previously committed or already copied into an archive.

## License and source-use review

The archive does not provide a complete third-party license inventory or a legal approval for every source connector. Review the individual provider terms, source registry status and applicable data-protection/copyright requirements before operational or commercial use.
