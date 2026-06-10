"""
AegisNet - AI-Based Network Threat Analysis Platform

Main FastAPI application entry point.
"""


from __future__ import annotations

import asyncio
import csv
import functools
from datetime import date
import io
import shutil
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Set
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
# pyrefly: ignore [missing-import]
import httpx
# pyrefly: ignore [missing-import]
from sqlalchemy import text
# pyrefly: ignore [missing-import]
import uvicorn

from agents.base import OllamaClient
from agents.cache import get_analysis_cache
from agents.outputs_storage import get_agent_outputs_storage
from case_api.routes import router as case_router
from core.auth import optional_auth, require_auth, resolve_user_identity
from core.auth_routes import router as auth_router
from core.config import get_settings
from core.ip_filter import is_ip_excluded, is_zscaler_ip
from core.logging import get_logger, setup_logging
from database import close_db, get_db_session, init_db
from file_intake.routes import router as file_router
from file_intake.service import FileIntakeService
from file_watcher import FileWatcher
from file_watcher.handler import handle_new_csv
from incidents.service import IncidentService
from log_parser.base import ParserRegistry
from normalization.deduplication import Deduplicator
from normalization.service import NormalizationService
from reports.writer import ReportWriter

from shared_models.events import RawEventRow

# Initialize logging
setup_logging()
logger = get_logger(__name__)


async def pre_flight_check() -> Dict[str, bool]:
    """Verify system readiness for air-gapped deployment."""
    settings = get_settings()
    results = {
        "database": False,
        "ollama_api": False,
        "ollama_model": False,
        "ollama_embed": False,
        "directories": True,
    }

    # 1. Check Database
    try:
        with get_db_session() as session:
            session.execute(text("SELECT 1"))
        results["database"] = True
    except Exception as e:
        logger.error(f"PRE-FLIGHT FAIL: Database connection failed | error={e}")

    # 2. Check Ollama API & Models
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            resp = await client.get(f"{settings.ollama_host}/api/tags")
            if resp.status_code == 200:
                results["ollama_api"] = True
                models_data = resp.json()
                available_models = [m["name"] for m in models_data.get("models", [])]
                
                results["ollama_model"] = any(settings.ollama_model in m for m in available_models)
                results["ollama_embed"] = any(settings.ollama_embed_model in m for m in available_models)
    except Exception as e:
        logger.error(f"PRE-FLIGHT FAIL: Ollama service unreachable at {settings.ollama_host} | error={e}")

    # Log report
    logger.info("--- PRE-FLIGHT READINESS REPORT ---")
    logger.info(f"Database: {'[OK]' if results['database'] else '[FAIL]'}")
    logger.info(f"Ollama API: {'[OK]' if results['ollama_api'] else '[FAIL]'}")
    logger.info(f"LLM Model: {'[OK]' if results['ollama_model'] else '[MISSING]'}")
    logger.info(f"Embed Model: {'[OK]' if results['ollama_embed'] else '[MISSING]'}")
    logger.info("-----------------------------------")
    return results


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    settings = get_settings()
    logger.info(f"AegisNet starting | version={settings.app_version}, debug={settings.debug}")

    # Ensure directories exist
    settings.ensure_dirs()

    # Initialize database
    init_db()
    
    # Pre-flight readiness check
    await pre_flight_check()

    # Start file watcher — auto-analyze CSVs dropped into data/
    watcher = FileWatcher(on_new_file=handle_new_csv, watch_dir=settings.data_dir)
    await watcher.start()



    yield

    # Cleanup on shutdown
    await watcher.stop()

    close_db()
    logger.info("AegisNet shutting down")



# Create FastAPI app
app = FastAPI(
    title="AegisNet",
    description="AI-Based Network Threat Analysis Platform",
    version=get_settings().app_version,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173", "http://localhost:5174", "http://10.170.25.3:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Include routers
app.include_router(auth_router, prefix="/api/v1")
app.include_router(file_router, prefix="/api/v1")
app.include_router(case_router, prefix="/api/v1", dependencies=[Depends(require_auth)])


# Health check endpoint
@app.get("/health", tags=["Health"])
async def health_check() -> Dict[str, Any]:
    """Check system health."""
    settings = get_settings()

    # Check Ollama availability
    ollama_ok = False
    try:
        client = OllamaClient()
        ollama_ok = await client.health_check()
        await client.close()
    except Exception:
        pass

    return {
        "status": "healthy" if ollama_ok else "degraded",
        "version": settings.app_version,
        "ollama": {
            "available": ollama_ok,
            "host": settings.ollama_host,
            "model": settings.ollama_model,
        },
        "storage": {
            "raw_path": str(settings.raw_storage_dir),
            "processed_path": str(settings.processed_dir),
        },
    }


# Root endpoint
@app.get("/", tags=["Root"])
async def root() -> Dict[str, str]:
    """Root endpoint."""
    return {
        "name": "AegisNet",
        "description": "AI-Based Network Threat Analysis Platform",
        "docs": "/docs",
    }


# Analysis endpoint — Three-Tier Pipeline
@app.post("/api/v1/analyze", tags=["Analysis"])
async def analyze_file(
    file_id: str,
    current_user: str = Depends(optional_auth),
) -> Dict[str, Any]:
    """
    New 2-Stage Analysis Pipeline:
    1. Parse & Normalize events
    2. Aggregator Engine
    3. Single Llama 3.1 Analysis Agent
    4. Incident Creation
    """
    settings = get_settings()
    logger.info(f"Starting 2-stage analysis pipeline | file_id={file_id}")

    # — Step 0: Get & parse file ————————————————————————————————————————————
    file_service = FileIntakeService()
    file_metadata = await file_service.get_file(file_id)

    if not file_metadata:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"File not found: {file_id}",
        )

    await file_service.start_processing(file_id)

    try:
        content = await file_service.get_file_content(file_id)
        if not content:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"File content not found: {file_id}",
            )

        text = content.decode("utf-8")
        dict_reader = csv.DictReader(io.StringIO(text))
        rows = []
        fieldnames = dict_reader.fieldnames or []
        last_field = fieldnames[-1] if fieldnames else None
        
        for row in dict_reader:
            if None in row and last_field:
                # If there are extra columns because of unquoted commas, stitch them into the last valid field
                extra_parts = [str(x) for x in row[None] if x is not None]
                if extra_parts:
                    row[last_field] = str(row[last_field]) + "," + ",".join(extra_parts)
                del row[None]
                
            cleaned_row = {k: v for k, v in row.items() if k is not None}
            rows.append(cleaned_row)

        row_number_offset = 2

        fieldnames = dict_reader.fieldnames or []
        if fieldnames and len(fieldnames) == 1:
            first_col = (fieldnames[0] or "").strip()
            looks_like_raw_log = first_col.startswith("<") and ("HTTP/" in first_col or "httpd[" in first_col)
            if looks_like_raw_log:
                plain_reader = csv.reader(io.StringIO(text))
                rows = []
                for row in plain_reader:
                    if not row:
                        continue
                    value = (row[0] or "").strip()
                    if value:
                        rows.append({"logevent": value})
                row_number_offset = 1
                logger.info("Detected headerless raw log format; using single-column fallback parser path")

        if not rows:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File contains no data rows",
            )

        columns = list(rows[0].keys())
        parser = ParserRegistry.detect_parser(columns, rows[:5])

        raw_rows = [
            RawEventRow(
                file_id=UUID(file_id),
                row_number=i + row_number_offset,
                raw_data=row,
            )
            for i, row in enumerate(rows)
        ]

        loop = asyncio.get_event_loop()
        parsed_events = await loop.run_in_executor(None, parser.parse_batch, raw_rows)

        normalizer = NormalizationService()
        event_batch = await loop.run_in_executor(None, normalizer.normalize_batch_parallel, parsed_events)

        logger.info(f"Parse & normalize complete | file_id={file_id}, events={len(event_batch.events)}")
        
        # Save Normalized JSONL
        from normalization.deduplication import Deduplicator
        deduplicator = Deduplicator()
        
        # Actually perform deduplication
        deduplicated_events = await loop.run_in_executor(
            None, 
            deduplicator.deduplicate, 
            event_batch.events
        )
        event_batch.events = deduplicated_events
        
        await loop.run_in_executor(
            None, 
            deduplicator.write_jsonl, 
            event_batch.events, 
            settings.processed_dir, 
            file_id
        )

        # — STAGE 1: Aggregator Engine ————————————————————————————————
        from aggregator.engine import AggregatorEngine
        engine = AggregatorEngine()
        profiles = await loop.run_in_executor(None, engine.process_batch, event_batch.events)
        
        logger.info(f"Aggregator complete | profiles={len(profiles)}")
        
        # Save Parquet Chunks
        from rollups.chunk_storage import get_chunk_storage
        chunk_storage = get_chunk_storage()
        await loop.run_in_executor(None, chunk_storage.store_chunks, file_id, profiles)

        # Save ALL profiles to data/processed/profiles/
        import json as _json
        profiles_dir = settings.processed_dir / "profiles"
        profiles_dir.mkdir(parents=True, exist_ok=True)
        profiles_file = profiles_dir / f"{file_id}_profiles.json"
        try:
            profiles_data = {
                "file_id": file_id,
                "filename": file_metadata.original_filename,
                "total_profiles": len(profiles),
                "entity_profiles": sum(1 for p in profiles if p.profile_type == "entity"),
                "target_profiles": sum(1 for p in profiles if p.profile_type == "target"),
                "profiles": [p.model_dump(by_alias=True) for p in profiles]
            }
            profiles_file.write_text(_json.dumps(profiles_data, default=str, indent=2))
            logger.info(f"Profiles saved | path={profiles_file}, count={len(profiles)}")
        except Exception as e:
            logger.warning(f"Failed to save profiles to disk: {e}")


        # — STAGE 2: LLM Analysis & Incident Creation ————————————————————————————————
        from agents.analysis_agent import AnalysisAgent
        from uuid import uuid4
        agent = AnalysisAgent()
        incident_service = IncidentService()
        
        from agents.campaign_agent import CampaignAgent
        
        all_incidents = []
        ai_outputs = []
        
        # Priority Routing Filter — Tiered signature gating
        # Tier-1 (HIGH confidence): any single hit routes
        # Tier-2 (LOW confidence): require > 3 hits for corroboration
        LOW_CONF_THRESHOLD = 3
        suspicious_profiles = []
        for p in profiles:
            is_suspicious = False
            
            if p.profile_type == "entity":
                if p.signatures.high_confidence_hits > 0:
                    is_suspicious = True  # Tier-1: even 1 exploit hit routes
                elif p.signatures.low_confidence_hits > LOW_CONF_THRESHOLD:
                    is_suspicious = True  # Tier-2: generic keywords need corroboration
                elif p.user_context and getattr(p.user_context, "flood_score", 0) >= 50:
                    is_suspicious = True
                elif p.baseline_context.user_multiplier > 3.0 and p.traffic.request_count > 10:
                    is_suspicious = True
                elif p.baseline_context.ip_multiplier > 3.0 and p.traffic.request_count > 10:
                    is_suspicious = True
                elif p.status.ratio_404 > 0.3 and p.traffic.request_count > 10:
                    is_suspicious = True
                elif p.traffic.peak_rps > 15.0:
                    is_suspicious = True
                    
            elif p.profile_type == "target":
                if p.baseline_context.global_multiplier > 3.0 and p.traffic.request_count > 20:
                    is_suspicious = True
                elif (p.status.ratio_404 > 0.3 or p.status.ratio_500 > 0.3) and p.traffic.request_count > 20:
                    is_suspicious = True
                elif p.traffic.peak_rps > 50.0:
                    is_suspicious = True
                elif p.traffic.unique_urls > 50:
                    is_suspicious = True
                
            if is_suspicious:
                suspicious_profiles.append(p)
                
        logger.info(f"Priority Routing: {len(suspicious_profiles)} out of {len(profiles)} profiles selected for LLM analysis.")
        
        # Log specifics so the user knows exactly what was selected
        for idx, p in enumerate(suspicious_profiles, 1):
            identifier = p.src_ip if p.profile_type == "entity" else p.dst_ip
            user_id = getattr(p.user_context, "user", "None") if p.user_context else "None"
            logger.info(f"  [{idx}/{len(suspicious_profiles)}] Routed -> {p.profile_type.upper()}: {identifier} (User: {user_id}), Reqs: {p.traffic.request_count}, Sigs (H/L): {p.signatures.high_confidence_hits}/{p.signatures.low_confidence_hits}")

        # Concurrency limit for LLM calls using a Semaphore (sliding window approach)
        concurrency_limit = settings.agent_concurrency_limit
        semaphore = asyncio.Semaphore(concurrency_limit)
        batch_size = settings.profiles_per_llm_call
        
        # Prepare profiled dicts with chunk_ids
        profile_map = {}
        for p in suspicious_profiles:
            cid = str(uuid4())
            p_dict = p.model_dump(by_alias=True)
            p_dict["chunk_id"] = cid
            profile_map[cid] = (p, p_dict)
            
        profile_dicts = [item[1] for item in profile_map.values()]
        
        # Save the exact payload sent to LLM for debugging
        if profile_dicts:
            llm_payload_file = profiles_dir / f"{file_id}_llm_payload.json"
            try:
                llm_payload_file.write_text(_json.dumps(profile_dicts, default=str, indent=2))
                logger.info(f"Saved LLM payload to {llm_payload_file.name} for inspection.")
            except Exception as e:
                logger.warning(f"Failed to save LLM payload to disk: {e}")
        
        # Split into batches
        batches = [profile_dicts[i:i + batch_size] for i in range(0, len(profile_dicts), batch_size)]
        
        async def process_batch(batch):
            async with semaphore:
                try:
                    result = await agent.analyze_batch(batch)
                    return result.results
                except Exception as e:
                    logger.error(f"Agent analysis failed for batch of {len(batch)} profiles: {e}")
                    return []
                
        # Run filtered profile analyses concurrently in batches
        analysis_tasks = [process_batch(b) for b in batches]
        batch_results = await asyncio.gather(*analysis_tasks)
        
        # Flatten and map results back
        flat_results = [res for sublist in batch_results for res in sublist]
        
        from aggregator.baseline_store import get_baseline_store
        b_store = get_baseline_store()
        
        for result in flat_results:
            cid = result.chunk_id
            if cid in profile_map:
                profile, profile_dict = profile_map[cid]
                
                # --- Baseline Update Loop ---
                # Only benign/info profiles update the baseline
                is_benign = (result.attack_category.lower() in ["benign", "benign activity"]
                             or result.severity.lower() in ["info", "none"])
                if is_benign:
                    b_store.update_baselines(profile)
                    logger.debug(f"Updated EWMA baseline with benign profile (Type: {profile.profile_type}, Target: {profile.src_ip or profile.dst_ip})")
                
                ai_outputs.append({
                    "profile": profile_dict,
                    "analysis": result.model_dump(by_alias=True)
                })
                
                if not is_benign:
                    incident = incident_service.create_from_llm_analysis(
                        profile=profile,
                        analysis=result,
                        file_id=str(file_id)
                    )
                    if incident:
                        all_incidents.append(incident)

        logger.info(f"Analysis complete | file_id={file_id}, profiles={len(suspicious_profiles)}, incidents={len(all_incidents)}")

        # — STAGE 3: Campaign Correlation ————————————————————————————————
        if all_incidents:
            # Generate Rollup from Parquet to get Historical Context
            from rollups.service import RollupService
            rollup_service = RollupService()
            chunks_dir = str(settings.processed_dir / "rollup_chunks")
            rollup_result = await loop.run_in_executor(
                None,
                lambda: rollup_service.create_rollup_gpu(chunks_dir, min_actor_chunks=1)
            )

            campaign_agent = CampaignAgent()
            await incident_service.group_incidents_for_campaigns(
                all_incidents, 
                campaign_agent, 
                rollup_result=rollup_result
            )
            
        # — STAGE 4: Report Generation ————————————————————————————————
        from reports.writer import ReportWriter
        report_writer = ReportWriter()
        report_path = await loop.run_in_executor(
            None,
            lambda: report_writer.generate_report(
                file_id=file_id,
                filename=file_metadata.original_filename,
                events_parsed=len(parsed_events),
                events_normalized=len(event_batch.events),
                incidents=all_incidents,
            )
        )
        logger.info(f"Report generated: {report_path}")

        # Final Update
        await file_service.update_analysis_stats(
            file_id=file_id,
            events_normalized=len(event_batch.events),
            chunks_created=len(profiles),
            suspicious_chunks=len(profiles),
            ai_analyses=len(ai_outputs),
            incidents_created=len(all_incidents),
        )
        print(f"Analysis completed | file_id={file_id}", flush=True)

        return {
            "file_id": file_id,
            "events_parsed": len(parsed_events),
            "events_normalized": len(event_batch.events),
            "profiles_created": len(profiles),
            "total_incidents": len(all_incidents),
            "incident_ids": [str(i.incident_id) for i in all_incidents] if all_incidents else [],
        }

    except Exception as e:
        logger.error(f"Critical failure during analysis pipeline: {e}", exc_info=True)
        await file_service.mark_failed(file_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Analysis failed: {str(e)}",
        )

# — Clear All Data endpoint (for fresh testing) —————————————————————————————————
@app.delete("/api/v1/system/clear-all", tags=["System"])
async def clear_all_data(
    _current_user: str = Depends(optional_auth),
) -> Dict[str, Any]:
    """
    Clear ALL analysis data for fresh testing.
    Wipes: DB tables, raw files, processed files, reports, caches, threat state.
    """
    settings = get_settings()
    cleared = []

    # 1. Clear PostgreSQL tables
    try:
        with get_db_session() as session:
            for table in ['files', 'file_intakes', 'agent_outputs', 'behavior_summaries',
                          'cases', 'chunks', 'incidents', 'normalized_events']:
                try:
                    session.execute(text(f'DELETE FROM {table}'))
                except Exception:
                    pass  # Table may not exist
            session.commit()
            cleared.append('database_tables')
    except Exception as e:
        logger.warning(f"DB clear partial | error={e}")

    # 2. Clear raw files
    raw_dir = settings.raw_storage_dir
    if raw_dir.exists():
        shutil.rmtree(raw_dir)
        raw_dir.mkdir(parents=True, exist_ok=True)
        cleared.append('raw_files')

    processed_dir = settings.processed_dir
    if processed_dir.exists():
        shutil.rmtree(processed_dir)
        processed_dir.mkdir(parents=True, exist_ok=True)
        cleared.append('processed_files')

    # 4. Clear generated reports (only .md files — preserve source code)
    reports_dir = settings.base_dir / 'reports'
    if reports_dir.exists():
        report_files = list(reports_dir.glob('*_report.md'))
        for f in report_files:
            f.unlink()
        if report_files:
            cleared.append(f'reports ({len(report_files)} files)')

    # 5. Clear analysis cache from memory
    try:
        cache = get_analysis_cache()
        cache._memory_cache.clear()
        cleared.append('analysis_cache')
    except Exception:
        pass

    logger.info(f"All data cleared for fresh testing | cleared={cleared}")

    return {
        "status": "success",
        "message": "All data cleared. Ready for fresh testing.",
        "cleared": cleared,
    }


# Error handlers
@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    """Handle uncaught exceptions."""
    logger.error(f"Unhandled exception | error={exc}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error"},
    )


if __name__ == "__main__":
    settings = get_settings()
    uvicorn.run(
        "main:app",
        host=settings.api_host,
        port=settings.api_port,
        reload=settings.debug,
    )

   
