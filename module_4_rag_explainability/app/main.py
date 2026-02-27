"""
RAG Explainability Service API
==============================
FastAPI service providing RAG-based threat intelligence explanations.
"""
import logging
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Dict, Any, List, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

try:
    from app.config import settings
    from app.vector_store import VectorStore, get_vector_store
    from app.llm_engine import LLMEngine, get_llm_engine
except ImportError:
    from config import settings
    from vector_store import VectorStore, get_vector_store
    from llm_engine import LLMEngine, get_llm_engine

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Global instances
vector_store: Optional[VectorStore] = None
llm_engine: Optional[LLMEngine] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifecycle manager."""
    global vector_store, llm_engine
    
    # Startup
    logger.info("Starting RAG Explainability Service...")
    
    try:
        # Initialize vector store
        logger.info("Loading vector store...")
        vector_store = get_vector_store()
        stats = vector_store.get_stats()
        logger.info(f"Vector store loaded: {stats['num_documents']} documents")
        
        # Initialize LLM engine
        logger.info("Initializing LLM engine...")
        llm_engine = get_llm_engine()
        status = llm_engine.get_status()
        logger.info(f"LLM engine ready: {status['active_provider']}")
        
    except Exception as e:
        logger.error(f"Startup error: {e}")
        raise
    
    yield
    
    # Shutdown
    logger.info("Shutting down RAG Explainability Service...")


# Create FastAPI app
app = FastAPI(
    title="RAG Threat Intelligence Service",
    description="Retrieval-Augmented Generation service for cybersecurity threat explanations",
    version="1.0.0",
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


# ============== Root Endpoint ==============

@app.get("/")
async def root():
    """Root endpoint with API information."""
    return {
        "service": "RAG Threat Intelligence Service",
        "version": "1.0.0",
        "status": "running",
        "endpoints": {
            "health": "/health",
            "explain": "/explain",
            "docs": "/docs"
        },
        "message": "Use /health for health check or /docs for API documentation"
    }


# ============== Pydantic Models ==============

class AlertRequest(BaseModel):
    """Request model for alert explanation."""
    source_ip: str = Field(..., description="Source IP address of the alert")
    anomaly_score: float = Field(..., ge=0, le=1, description="Anomaly score (0-1)")
    top_features: Dict[str, float] = Field(
        default_factory=dict,
        description="Dictionary of feature names to values"
    )
    attack_hypothesis: Optional[str] = Field(
        None,
        description="Optional initial hypothesis about the attack"
    )
    
    class Config:
        json_schema_extra = {
            "example": {
                "source_ip": "192.168.1.100",
                "anomaly_score": 0.89,
                "top_features": {
                    "port_entropy": 6.66,
                    "conn_rate": 150.5,
                    "unique_dest_ports": 87
                },
                "attack_hypothesis": "Possible port scanning activity"
            }
        }


class ExplanationResponse(BaseModel):
    """Response model for threat explanation."""
    attack_type: str
    mitre_id: str
    confidence: str
    risk_level: str
    explanation: str
    mitigation_steps: List[str]
    cited_sources: List[str]
    processing_time_ms: Optional[float] = None
    provider: Optional[str] = None
    anomaly_score: Optional[float] = None


class SearchResult(BaseModel):
    """Model for knowledge search result."""
    text: str
    source: str
    section: Optional[str] = None
    type: Optional[str] = None
    similarity_score: float


class HealthResponse(BaseModel):
    """Health check response."""
    status: str
    vector_store: Dict[str, Any]
    llm_engine: Dict[str, Any]
    timestamp: str


# ============== API Endpoints ==============

@app.get("/health", response_model=HealthResponse, tags=["System"])
async def health_check():
    """
    Check system health status.
    
    Returns status of vector store and LLM engine components.
    """
    try:
        vs_stats = vector_store.get_stats() if vector_store else {"status": "not initialized"}
        llm_status = llm_engine.get_status() if llm_engine else {"status": "not initialized"}
        
        return HealthResponse(
            status="healthy",
            vector_store=vs_stats,
            llm_engine=llm_status,
            timestamp=datetime.utcnow().isoformat()
        )
    except Exception as e:
        return HealthResponse(
            status="unhealthy",
            vector_store={"error": str(e)},
            llm_engine={"error": str(e)},
            timestamp=datetime.utcnow().isoformat()
        )


@app.post("/explain", response_model=ExplanationResponse, tags=["RAG"])
async def explain_alert(alert: AlertRequest):
    """
    Generate RAG-based explanation for an anomaly alert.
    
    Takes alert details and:
    1. Retrieves relevant threat intelligence from knowledge base
    2. Uses LLM to generate structured explanation
    3. Returns explanation with MITRE mapping and mitigations
    """
    import time
    start_time = time.time()
    
    if not vector_store or not llm_engine:
        raise HTTPException(status_code=503, detail="Service not fully initialized")
    
    try:
        # Build search query from alert
        feature_keywords = " ".join(alert.top_features.keys())
        search_query = f"{alert.attack_hypothesis or ''} {feature_keywords}".strip()
        
        if not search_query:
            search_query = "network anomaly detection threat"
        
        logger.info(f"Processing alert from {alert.source_ip}, score={alert.anomaly_score}")
        logger.info(f"Search query: {search_query}")
        
        # Retrieve relevant context
        retrieved_docs = vector_store.retrieve_top_k(search_query, k=settings.TOP_K_RESULTS)
        logger.info(f"Retrieved {len(retrieved_docs)} relevant chunks")
        
        # Generate explanation
        alert_dict = {
            "source_ip": alert.source_ip,
            "anomaly_score": alert.anomaly_score,
            "top_features": alert.top_features,
            "attack_hypothesis": alert.attack_hypothesis
        }
        
        explanation = await llm_engine.generate_explanation(alert_dict, retrieved_docs)
        
        # Calculate processing time
        processing_time = (time.time() - start_time) * 1000
        
        return ExplanationResponse(
            attack_type=explanation.get("attack_type", "Unknown"),
            mitre_id=explanation.get("mitre_id", "Unknown"),
            confidence=explanation.get("confidence", "LOW"),
            risk_level=explanation.get("risk_level", "MEDIUM"),
            explanation=explanation.get("explanation", "No explanation available"),
            mitigation_steps=explanation.get("mitigation_steps", []),
            cited_sources=explanation.get("cited_sources", []),
            processing_time_ms=processing_time,
            provider=explanation.get("_provider"),
            anomaly_score=alert.anomaly_score
        )
        
    except Exception as e:
        logger.error(f"Error generating explanation: {e}")
        raise HTTPException(status_code=500, detail=f"Explanation generation failed: {str(e)}")


@app.get("/knowledge/search", response_model=List[SearchResult], tags=["Knowledge Base"])
async def search_knowledge(
    q: str = Query(..., min_length=2, description="Search query"),
    k: int = Query(default=5, ge=1, le=20, description="Number of results")
):
    """
    Search the threat intelligence knowledge base.
    
    Manual search interface for analysts to query MITRE ATT&CK,
    NIST guidelines, SOC playbooks, and CVE information.
    """
    if not vector_store:
        raise HTTPException(status_code=503, detail="Vector store not initialized")
    
    try:
        results = vector_store.retrieve_top_k(q, k=k)
        
        return [
            SearchResult(
                text=r["text"][:500] + "..." if len(r["text"]) > 500 else r["text"],
                source=r.get("metadata", {}).get("source", "Unknown"),
                section=r.get("metadata", {}).get("section"),
                type=r.get("metadata", {}).get("type"),
                similarity_score=r.get("similarity_score", 0)
            )
            for r in results
        ]
        
    except Exception as e:
        logger.error(f"Search error: {e}")
        raise HTTPException(status_code=500, detail=f"Search failed: {str(e)}")


@app.get("/knowledge/stats", tags=["Knowledge Base"])
async def knowledge_stats():
    """Get knowledge base statistics."""
    if not vector_store:
        raise HTTPException(status_code=503, detail="Vector store not initialized")
    
    return vector_store.get_stats()


@app.get("/mitre/techniques", tags=["MITRE ATT&CK"])
async def list_mitre_techniques():
    """
    List MITRE ATT&CK techniques in the knowledge base.
    """
    if not vector_store:
        raise HTTPException(status_code=503, detail="Vector store not initialized")
    
    techniques = {}
    for doc in vector_store.documents:
        metadata = doc.get("metadata", {})
        if metadata.get("type") == "mitre_attack":
            tech_id = metadata.get("technique_id", "Unknown")
            title = metadata.get("title", "Unknown")
            if tech_id not in techniques:
                techniques[tech_id] = title
    
    return {"techniques": techniques, "count": len(techniques)}


@app.post("/explain/batch", tags=["RAG"])
async def explain_batch(alerts: List[AlertRequest]):
    """
    Generate explanations for multiple alerts.
    
    Useful for batch processing of detection results.
    """
    if len(alerts) > 10:
        raise HTTPException(status_code=400, detail="Maximum 10 alerts per batch")
    
    results = []
    for alert in alerts:
        try:
            result = await explain_alert(alert)
            results.append({"success": True, "result": result})
        except Exception as e:
            results.append({"success": False, "error": str(e)})
    
    return {"results": results, "total": len(alerts)}


# ============== Main ==============

def main():
    """Run the RAG service."""
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host=settings.API_HOST,
        port=settings.API_PORT,
        reload=True
    )


if __name__ == "__main__":
    main()
