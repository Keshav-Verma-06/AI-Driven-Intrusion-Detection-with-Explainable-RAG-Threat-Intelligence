"""
Configuration for RAG Explainability Module
"""
import os
from pathlib import Path
from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    """Application settings with environment variable support."""
    
    # Paths
    BASE_DIR: Path = Path(__file__).parent.parent
    KNOWLEDGE_BASE_DIR: Path = BASE_DIR / "knowledge_base"
    RAW_CHUNKS_DIR: Path = KNOWLEDGE_BASE_DIR / "raw_chunks"
    VECTOR_STORE_DIR: Path = BASE_DIR / "vector_store"
    CONFIG_DIR: Path = BASE_DIR / "config"
    
    # Embedding Model
    EMBEDDING_MODEL: str = "sentence-transformers/all-MiniLM-L6-v2"
    EMBEDDING_DIMENSION: int = 384
    
    # Vector Store
    FAISS_INDEX_PATH: str = "faiss_index.index"
    INDEX_METADATA_PATH: str = "index_metadata.pkl"
    
    # Chunking
    CHUNK_SIZE: int = 400  # tokens
    CHUNK_OVERLAP: int = 50  # tokens
    
    # Retrieval
    TOP_K_RESULTS: int = 3
    SIMILARITY_THRESHOLD: float = 0.5
    
    # LLM Settings
    LLM_PROVIDER: str = "local"  # "local", "openai", "ollama"
    LOCAL_MODEL_PATH: Optional[str] = None
    OLLAMA_MODEL: str = "llama3.2:3b"
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OPENAI_MODEL: str = "gpt-4o-mini"
    OPENAI_API_KEY: Optional[str] = None
    
    # LLM Generation
    MAX_TOKENS: int = 1024
    TEMPERATURE: float = 0.1  # Low temperature for factual responses
    
    # API Settings
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 8003
    
    # Caching
    CACHE_TTL: int = 3600  # 1 hour
    CACHE_MAX_SIZE: int = 100
    
    # Feature to MITRE mapping rules
    FEATURE_MITRE_MAPPING: dict = {
        "port_entropy": {
            "high": "T1046",  # Network Service Discovery
            "description": "High port diversity indicates reconnaissance/port scanning"
        },
        "conn_rate": {
            "high": "T1498",  # Network Denial of Service
            "description": "High connection rate may indicate DDoS or flooding attack"
        },
        "failed_auth": {
            "high": "T1110",  # Brute Force
            "description": "Multiple failed authentications indicate brute force attempt"
        },
        "bytes_out": {
            "high": "T1048",  # Exfiltration Over Alternative Protocol
            "description": "Unusual outbound data volume may indicate data exfiltration"
        },
        "unique_dest_ips": {
            "high": "T1046",  # Network Service Discovery
            "description": "Many unique destinations indicate network scanning"
        },
        "packet_size_variance": {
            "high": "T1095",  # Non-Application Layer Protocol
            "description": "Unusual packet sizes may indicate covert channel or tunneling"
        }
    }
    
    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        extra = "ignore"


# Global settings instance
settings = Settings()

# Ensure directories exist
settings.KNOWLEDGE_BASE_DIR.mkdir(parents=True, exist_ok=True)
settings.RAW_CHUNKS_DIR.mkdir(parents=True, exist_ok=True)
settings.VECTOR_STORE_DIR.mkdir(parents=True, exist_ok=True)
settings.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
