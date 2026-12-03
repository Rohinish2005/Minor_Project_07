"""
app.py — FastAPI backend application for PacketParser-AI Web Dashboard.
"""

from __future__ import annotations

import io
import tempfile
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from starlette.requests import Request

from pcap_ai_parser.analyzer import (
    PayloadDecoder,
    TlsParser,
    normalize_payload,
)
from pcap_ai_parser.intelligence import HeuristicRiskScorer
from pcap_ai_parser.ml import (
    FeatureExtractor,
    ModelEvaluator,
    ThreatExplainer,
    generate_synthetic_dataset,
    get_default_model,
)
from pcap_ai_parser.models.packet import PacketRecord
from pcap_ai_parser.parser.dpkt_parser import DpktParser
from pcap_ai_parser.reporting import (
    build_analysis_payload,
    export_json,
    generate_pdf_report,
)

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
STATIC_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(
    title="PacketParser-AI",
    description="Intelligent PCAP Payload Decoder and Text Normalizer",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# Pre-configured analyst accounts for SOC triage demonstration
DEFAULT_USERS = {
    "admin": {
        "username": "admin",
        "name": "Alex Mercer",
        "role": "Lead SOC Analyst",
        "clearance": "Tier 3 - Full Decryption",
        "avatar": "shield",
        "status": "Active Triage",
    },
    "analyst": {
        "username": "analyst",
        "name": "Jordan Hayes",
        "role": "Senior Forensics Specialist",
        "clearance": "Tier 2 - Packet Forensics",
        "avatar": "search",
        "status": "Deep Packet Analysis",
    },
    "operator": {
        "username": "operator",
        "name": "Sam Rivera",
        "role": "Incident Responder",
        "clearance": "Tier 2 - Incident Triage",
        "avatar": "zap",
        "status": "Incident Response",
    },
    "guest": {
        "username": "guest",
        "name": "Audit Observer",
        "role": "Compliance Auditor",
        "clearance": "Tier 1 - Read Only",
        "avatar": "file",
        "status": "Auditing",
    },
}

class LoginRequest(BaseModel):
    username: str
    password: str
    role: str | None = None

# In-memory session store for analyst triage
CURRENT_SESSION: dict[str, Any] = {
    "filename": None,
    "analysis": None,
    "raw_records": {},
    "user": DEFAULT_USERS["admin"],
    "login_time": time.time(),
}


def _analyze_pcap_file(pcap_path: Path) -> dict[str, Any]:
    """Parse PCAP file and run full forensics and intelligence pipelines."""
    records: list[PacketRecord] = []
    stats = {}

    with DpktParser(pcap_path) as parser:
        for rec in parser.parse():
            records.append(rec)
        stats = parser.summary()

    analysis = build_analysis_payload(records, str(pcap_path.name), stats=stats)

    # Build timeline series for interactive chart drill-downs
    timeline_points = []
    start_time = records[0].timestamp if records else 0.0
    for p in analysis.get("packets", []):
        rel_time = round(p["timestamp"] - start_time, 4) if start_time else 0.0
        timeline_points.append({
            "packet_number": p["packet_number"],
            "rel_time": rel_time,
            "timestamp": p["timestamp"],
            "wire_length": p["wire_length"],
            "risk_score": p["risk_score"],
            "severity": p["severity"],
            "protocol": p["protocol"],
            "has_payload": p["payload_length"] > 0,
        })
    analysis["timeline"] = timeline_points

    # Store in memory for instant packet lookup
    CURRENT_SESSION["filename"] = pcap_path.name
    CURRENT_SESSION["analysis"] = analysis
    CURRENT_SESSION["raw_records"] = {rec.packet_number: rec for rec in records}

    return analysis


@app.get("/", response_class=HTMLResponse)
async def serve_dashboard(request: Request):
    """Render main web dashboard."""
    has_data = CURRENT_SESSION["analysis"] is not None
    user = CURRENT_SESSION.get("user") or DEFAULT_USERS["admin"]
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "has_data": has_data,
            "filename": CURRENT_SESSION["filename"],
            "user": user,
        },
    )


@app.get("/api/auth/me")
def get_current_user():
    """Return currently active analyst profile."""
    user = CURRENT_SESSION.get("user") or DEFAULT_USERS["admin"]
    uptime_sec = int(time.time() - CURRENT_SESSION.get("login_time", time.time()))
    return {
        "authenticated": True,
        "user": user,
        "uptime_seconds": uptime_sec,
    }


@app.post("/api/auth/login")
def login(req: LoginRequest):
    """Authenticate an analyst into the forensic console."""
    username = (req.username or "").strip().lower()
    
    # Check if matched pre-set user
    matched_user = DEFAULT_USERS.get(username)
    if not matched_user:
        # Allow custom login with provided role or fallback
        matched_user = {
            "username": username or "analyst",
            "name": (req.username or "Custom Analyst").title(),
            "role": req.role or "Forensic Investigator",
            "clearance": "Tier 2 - Field Triage",
            "avatar": "user",
            "status": "Active Session",
        }
    elif req.role:
        # Override role if explicitly requested
        matched_user = {**matched_user, "role": req.role}

    CURRENT_SESSION["user"] = matched_user
    CURRENT_SESSION["login_time"] = time.time()

    return {
        "success": True,
        "message": f"Security clearance granted for {matched_user['name']}",
        "user": matched_user,
    }


@app.post("/api/auth/logout")
def logout():
    """Sign out analyst session and switch to Guest Auditor."""
    CURRENT_SESSION["user"] = DEFAULT_USERS["guest"]
    CURRENT_SESSION["login_time"] = time.time()
    return {"success": True, "user": DEFAULT_USERS["guest"]}


@app.post("/api/upload")
async def upload_pcap(file: UploadFile = File(...)):
    """Upload and process a PCAP / PCAPng capture file."""
    if not file.filename:
        raise HTTPException(status_code=400, detail="No file provided")

    suffix = Path(file.filename).suffix.lower()
    if suffix not in (".pcap", ".pcapng", ".cap"):
        raise HTTPException(
            status_code=400,
            detail="Unsupported format. Please upload a .pcap, .pcapng, or .cap file.",
        )

    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        content = await file.read()
        tmp.write(content)
        tmp_path = Path(tmp.name)

    try:
        analysis = _analyze_pcap_file(tmp_path)
        CURRENT_SESSION["filename"] = file.filename
        analysis["metadata"]["source_file"] = file.filename
        return analysis
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to parse PCAP: {exc}") from exc
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except Exception:
                pass


@app.post("/api/load-sample")
async def load_sample_pcap():
    """Load the built-in synthetic attack sample PCAP for demonstration."""
    # Find sample.pcap in data/samples
    candidates = [
        Path.cwd() / "data" / "samples" / "sample.pcap",
        BASE_DIR.parents[2] / "data" / "samples" / "sample.pcap",
    ]
    sample_file = None
    for cand in candidates:
        if cand.exists():
            sample_file = cand
            break

    if not sample_file:
        raise HTTPException(
            status_code=404,
            detail="Sample PCAP file not found. Run scripts/generate_sample_pcap.py first.",
        )

    try:
        analysis = _analyze_pcap_file(sample_file)
        return analysis
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to parse sample: {exc}") from exc


@app.get("/api/analysis")
async def get_current_analysis():
    """Return the currently loaded analysis data."""
    if not CURRENT_SESSION["analysis"]:
        raise HTTPException(status_code=404, detail="No PCAP has been analyzed yet.")
    return CURRENT_SESSION["analysis"]


@app.get("/api/packets/{packet_number}")
async def get_packet_inspection(packet_number: int):
    """
    Return comprehensive multi-base byte representations,
    decoded payloads, and threat analysis for a specific packet.
    """
    rec: PacketRecord | None = CURRENT_SESSION["raw_records"].get(packet_number)
    if not rec:
        raise HTTPException(status_code=404, detail=f"Packet #{packet_number} not found.")

    # 1. Byte normalization
    norm = normalize_payload(rec.payload)

    # 2. Decoding
    decoder = PayloadDecoder()
    artifacts = decoder.decode_all(rec.payload) if rec.payload else []
    decoded_texts = [a.decoded_text for a in artifacts]

    # 3. Threat Assessment
    scorer = HeuristicRiskScorer()
    assessment = scorer.evaluate(rec, decoded_texts=decoded_texts)

    # 4. TLS Record Parsing (if TLS payload)
    tls_records = []
    if rec.payload and TlsParser.is_tls_payload(rec.payload):
        tls_records = [r.to_dict() for r in TlsParser.parse_records(rec.payload)]

    # 5. Machine Learning Inference & SHAP Explainability
    ml_model = get_default_model()
    feat_vector = FeatureExtractor.extract_features(
        rec,
        decoded_texts=decoded_texts,
        ioc_count=len(assessment.iocs),
        artifacts_count=len(artifacts),
    )
    ml_pred = ml_model.predict_packet(feat_vector)
    explainer = ThreatExplainer(ml_model)
    ml_explanation = explainer.explain_packet(feat_vector, top_k=5)

    return {
        "packet_number": rec.packet_number,
        "timestamp": rec.timestamp,
        "protocol": rec.transport_proto or rec.network_proto,
        "app_proto": rec.app_proto or "Unknown",
        "wire_length": rec.wire_length,
        "payload_length": rec.payload_length,
        "src": f"{rec.src_ip}:{rec.src_port}" if rec.src_port else rec.src_ip,
        "dst": f"{rec.dst_ip}:{rec.dst_port}" if rec.dst_port else rec.dst_ip,
        "tcp_flags": rec.tcp_flags,
        "byte_normalization": norm.to_dict(),
        "decoded_artifacts": [a.to_dict() for a in artifacts],
        "threat_assessment": assessment.to_dict(),
        "tls_records": tls_records,
        "ml_threat": ml_pred,
        "ml_explanation": ml_explanation,
    }


@app.get("/api/ml/model-info")
def get_ml_model_info():
    """Return Random Forest architecture, feature importance rankings, and status."""
    ml_model = get_default_model()
    importances = ml_model.get_feature_importances()
    sorted_importances = sorted(importances.items(), key=lambda x: x[1], reverse=True)
    return {
        "model_name": "Random Forest Threat Classifier",
        "n_estimators": ml_model.n_estimators,
        "max_depth": ml_model.max_depth,
        "n_classes": ml_model.n_classes,
        "features_count": len(FeatureExtractor.get_feature_names()),
        "feature_importances": [
            {"feature": k, "importance": v, "importance_pct": round(v * 100, 2)}
            for k, v in sorted_importances
        ],
    }


@app.get("/api/ml/evaluate")
def evaluate_models():
    """Execute full comparative evaluation benchmark between Heuristic, ML, and Hybrid."""
    results = ModelEvaluator.evaluate_all(test_samples_per_class=60)
    return results


@app.get("/api/export/pdf")
async def export_pdf():
    """Download PDF forensic report for current analysis."""
    if not CURRENT_SESSION["analysis"]:
        raise HTTPException(status_code=400, detail="No active analysis to export.")

    with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as tmp:
        tmp_path = Path(tmp.name)

    try:
        generate_pdf_report(CURRENT_SESSION["analysis"], tmp_path)
        with open(tmp_path, "rb") as f:
            pdf_bytes = f.read()

        filename = f"PacketParser_Report_{CURRENT_SESSION['filename'] or 'capture'}.pdf"
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except Exception:
                pass


@app.get("/api/export/json")
async def export_json_report():
    """Download structured JSON report for current analysis."""
    if not CURRENT_SESSION["analysis"]:
        raise HTTPException(status_code=400, detail="No active analysis to export.")

    filename = f"PacketParser_Report_{CURRENT_SESSION['filename'] or 'capture'}.json"
    return Response(
        content=export_json_content(CURRENT_SESSION["analysis"]),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def export_json_content(data: dict) -> str:
    import json
    return json.dumps(data, indent=2, ensure_ascii=False)
