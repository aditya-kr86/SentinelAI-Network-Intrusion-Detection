"""
FastAPI Service for Network Intrusion Detection System
======================================================
Production-ready API with:
- Static file serving for HTML/CSS/JS
- /predict endpoint with SHAP explainability
- /health endpoint
- CORS support

Author: Network Security AI Team
Version: 1.0.0
"""

import os
import sys
import logging
from pathlib import Path
from datetime import datetime
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
import uvicorn

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))
# Add api dir to path for schema import
sys.path.insert(0, os.path.dirname(__file__))

from schema import (
    NetworkTrafficInput, PredictionOutput, PredictionWithExplanation,
    BatchPredictionInput, BatchPredictionOutput, HealthCheckResponse,
    ModelInfoResponse, FeatureImportanceResponse, ErrorResponse,
    SAMPLE_NORMAL_TRAFFIC, SAMPLE_DOS_ATTACK, SAMPLE_PROBE_ATTACK, SAMPLE_R2L_ATTACK
)
from inference import IntrusionDetector

# Configure logging (console only)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Global variables
detector: IntrusionDetector = None
start_time: datetime = None
API_VERSION = "1.0.0"

# Paths
BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager."""
    global detector, start_time
    
    # Startup
    logger.info("Starting Network Intrusion Detection API...")
    start_time = datetime.now()
    
    # Initialize detector - try latest folder first
    models_dir = os.environ.get('MODELS_DIR', str(BASE_DIR / 'models' / 'latest'))
    
    # Fallback to root models dir if latest doesn't exist
    if not os.path.exists(models_dir):
        models_dir = str(BASE_DIR / 'models')
    
    detector = IntrusionDetector(models_dir=models_dir)
    
    if detector.load():
        logger.info(f"Model loaded successfully from {models_dir}")
    else:
        logger.warning("Model not loaded - some endpoints may not work")
    
    yield
    
    # Shutdown
    logger.info("Shutting down API...")


# Create FastAPI app
app = FastAPI(
    title="SecureNet AI - Network Intrusion Detection",
    description="AI-powered network traffic analysis with dual-stage ML pipeline and SHAP explainability",
    version=API_VERSION,
    lifespan=lifespan
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount static files
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ============================================================================
# API Endpoints
# ============================================================================

@app.get("/", response_class=HTMLResponse)
async def root():
    """Serve the web UI."""
    index_path = STATIC_DIR / "index.html"
    if index_path.exists():
        return FileResponse(str(index_path), media_type="text/html")
    return HTMLResponse("<h1>SecureNet AI</h1><p>Static files not found. Please check deployment.</p>")


@app.get("/health", response_model=HealthCheckResponse)
async def health_check():
    """
    Health check endpoint.
    Returns service status and model information.
    """
    uptime = (datetime.now() - start_time).total_seconds() if start_time else 0
    
    return HealthCheckResponse(
        status="healthy" if detector and detector._is_loaded else "degraded",
        model_loaded=detector._is_loaded if detector else False,
        version=API_VERSION,
        threshold=detector.threshold if detector else 0.5,
        uptime_seconds=uptime
    )


@app.post("/predict", response_model=PredictionWithExplanation)
async def predict(input_data: NetworkTrafficInput):
    """
    Predict if network traffic is an intrusion attempt.
    
    Returns prediction with confidence score, risk level,
    and SHAP-based explanation of contributing factors.
    """
    if not detector or not detector._is_loaded:
        raise HTTPException(
            status_code=503,
            detail="Model not loaded. Please ensure models are trained and available."
        )
    
    try:
        # Convert to dict for inference
        data = input_data.model_dump()
        
        # Get prediction with explanation
        result = detector.predict_with_explanation(data)
        
        # Log prediction
        logger.info(f"Prediction: {result['prediction']} | Risk: {result['risk_level']} | Prob: {result['attack_probability']:.3f}")
        
        return result
        
    except Exception as e:
        logger.error(f"Prediction error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/predict/basic", response_model=PredictionOutput)
async def predict_basic(input_data: NetworkTrafficInput):
    """
    Basic prediction without SHAP explanation.
    Faster response for high-throughput scenarios.
    """
    if not detector or not detector._is_loaded:
        raise HTTPException(status_code=503, detail="Model not loaded.")
    
    try:
        data = input_data.model_dump()
        result = detector.predict(data)
        return result
    except Exception as e:
        logger.error(f"Prediction error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/predict/batch", response_model=BatchPredictionOutput)
async def predict_batch(batch_input: BatchPredictionInput):
    """Batch prediction for multiple samples."""
    if not detector or not detector._is_loaded:
        raise HTTPException(status_code=503, detail="Model not loaded.")
    
    try:
        start = datetime.now()
        
        predictions = []
        attack_count = 0
        
        for sample in batch_input.samples:
            data = sample.model_dump()
            result = detector.predict(data)
            predictions.append(result)
            if result['is_attack']:
                attack_count += 1
        
        processing_time = (datetime.now() - start).total_seconds() * 1000
        
        return BatchPredictionOutput(
            predictions=predictions,
            total_samples=len(predictions),
            attack_count=attack_count,
            normal_count=len(predictions) - attack_count,
            processing_time_ms=processing_time
        )
    except Exception as e:
        logger.error(f"Batch prediction error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/model-info", response_model=ModelInfoResponse)
async def get_model_info():
    """Get model metadata and configuration."""
    if not detector:
        raise HTTPException(status_code=503, detail="Detector not initialized")
    
    return detector.get_model_info()


@app.get("/feature-importance", response_model=FeatureImportanceResponse)
async def get_feature_importance():
    """Get global feature importance from the model."""
    if not detector or not detector._is_loaded:
        raise HTTPException(status_code=503, detail="Model not loaded.")
    
    try:
        features = detector.get_feature_importance(top_n=20)
        return FeatureImportanceResponse(features=features)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/samples/normal")
async def get_sample_normal():
    """Get sample normal traffic data."""
    return SAMPLE_NORMAL_TRAFFIC.model_dump()


@app.get("/samples/dos")
async def get_sample_dos():
    """Get sample DOS attack data."""
    return SAMPLE_DOS_ATTACK.model_dump()


@app.get("/samples/probe")
async def get_sample_probe():
    """Get sample probe attack data."""
    return SAMPLE_PROBE_ATTACK.model_dump()


@app.get("/samples/r2l")
async def get_sample_r2l():
    """Get sample R2L attack data."""
    return SAMPLE_R2L_ATTACK.model_dump()


# Error handlers
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception: {exc}")
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal server error",
            "detail": str(exc),
            "timestamp": datetime.now().isoformat()
        }
    )


if __name__ == "__main__":
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8000"))
    
    logger.info(f"Starting server on {host}:{port}")
    uvicorn.run(app, host=host, port=port)
