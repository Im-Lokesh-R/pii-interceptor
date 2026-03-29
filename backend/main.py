"""
main.py  —  PII Interceptor FastAPI Backend
────────────────────────────────────────────
Run:
    uvicorn main:app --host 127.0.0.1 --port 8000 --reload

The app uses a lifespan context so the spaCy model loads ONCE at startup
and is reused for every request (model load takes ~3-5 seconds).
"""

from contextlib import asynccontextmanager
from typing import List, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

import vault
from nlp_engine import PIIEngine, risk_level


# ─────────────────────────────────────────────────────────────────────────────
# Startup / shutdown
# ─────────────────────────────────────────────────────────────────────────────

engine: PIIEngine | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global engine
    vault.init_db()
    engine = PIIEngine()          # loads spaCy model here — once
    yield
    # nothing to clean up


app = FastAPI(
    title="PII Interceptor",
    description="Local-first PII detection API — spaCy + Presidio + AES-256 vault",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],          # browser extension origin
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─────────────────────────────────────────────────────────────────────────────
# Schemas
# ─────────────────────────────────────────────────────────────────────────────

class ScanRequest(BaseModel):
    text: str
    domain: str = "unknown"
    session_id: Optional[int] = None
    language: str = "en"


class EntityResult(BaseModel):
    entity_type: str
    mask_tag: str
    risk_level: int
    confidence: float
    start: int
    end: int


class ScanResponse(BaseModel):
    original_length: int
    sanitised_text: str
    pii_detected: bool
    entities_found: List[EntityResult]
    session_id: Optional[int]


class AuditRecord(BaseModel):
    id: int
    timestamp: str
    entity_type: str
    mask_tag: str
    domain_origin: str
    session_id: Optional[int]
    risk_level: int
    confidence: float


class StatsResponse(BaseModel):
    total_blocked: int
    high_risk_count: int
    session_count: int
    by_entity_type: list
    top_domains: list


# ─────────────────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/", tags=["health"])
def root():
    return {
        "status": "running",
        "version": "1.0.0",
        "nlp_engine": "spaCy en_core_web_lg + Presidio",
        "encryption": "AES-256-GCM",
    }


@app.post("/session/start", tags=["session"])
def session_start(domain: str = "unknown"):
    """Create a new browser session. Call once per page load."""
    sid = vault.start_session(domain)
    return {"session_id": sid}


@app.post("/scan", response_model=ScanResponse, tags=["scan"])
def scan(req: ScanRequest):
    """
    Main endpoint.  Analyses text, vaults any PII found, returns sanitised text.

    Steps:
    1. spaCy tokenise + POS tag
    2. Presidio recognisers (built-in + custom Indian PII)
    3. Build mask tags  →  replace in text
    4. Encrypt each raw value with AES-256-GCM  →  write to SQLite
    5. Return sanitised text + entity metadata
    """
    if not req.text.strip():
        raise HTTPException(400, "Empty text")
    if engine is None:
        raise HTTPException(503, "NLP engine not ready yet")

    results = engine.analyse(req.text, language=req.language)

    if not results:
        return ScanResponse(
            original_length=len(req.text),
            sanitised_text=req.text,
            pii_detected=False,
            entities_found=[],
            session_id=req.session_id,
        )

    sanitised, tag_map = engine.anonymise(req.text, results)

    entity_results: list[EntityResult] = []
    counters: dict[str, int] = {}

    for r in sorted(results, key=lambda x: x.start):
        cnt = counters.get(r.entity_type, 0) + 1
        counters[r.entity_type] = cnt
        tag = f"[{r.entity_type}_{cnt}]"
        raw = req.text[r.start:r.end]
        rl = risk_level(r.entity_type)

        vault.vault_entity(
            entity_type=r.entity_type,
            mask_tag=tag,
            raw_value=raw,
            domain=req.domain,
            session_id=req.session_id,
            risk_level=rl,
            confidence=round(r.score, 3),
        )

        entity_results.append(EntityResult(
            entity_type=r.entity_type,
            mask_tag=tag,
            risk_level=rl,
            confidence=round(r.score, 3),
            start=r.start,
            end=r.end,
        ))

    return ScanResponse(
        original_length=len(req.text),
        sanitised_text=sanitised,
        pii_detected=True,
        entities_found=entity_results,
        session_id=req.session_id,
    )


@app.get("/audit", response_model=List[AuditRecord], tags=["audit"])
def audit_log(limit: int = Query(100, ge=1, le=1000)):
    """Return the most recent audit records (newest first)."""
    return vault.fetch_audit(limit)


@app.get("/audit/stats", response_model=StatsResponse, tags=["audit"])
def audit_stats():
    """Summary statistics for the dashboard."""
    return vault.fetch_stats()


@app.get("/audit/reveal/{record_id}", tags=["audit"])
def audit_reveal(record_id: int):
    """
    Decrypt and return the raw PII for a record.
    ⚠  Admin/dev use only — remove or gate behind auth in production.
    """
    value = vault.reveal_entity(record_id)
    if value is None:
        raise HTTPException(404, "Record not found")
    return {"id": record_id, "raw_value": value}


@app.delete("/audit/clear", tags=["audit"])
def audit_clear():
    """Wipe the audit log and session log. Dev only."""
    vault.clear_all()
    return {"cleared": True}
