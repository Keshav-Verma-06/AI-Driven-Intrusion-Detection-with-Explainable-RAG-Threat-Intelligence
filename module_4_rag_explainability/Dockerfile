# Module 4: RAG-Based Threat Intelligence & Explainability
FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Download embedding model during build (cached)
RUN python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('sentence-transformers/all-MiniLM-L6-v2')"

# Copy application code
COPY app/ ./app/
COPY scripts/ ./scripts/
COPY config/ ./config/

# Copy knowledge base and vector store (if pre-built)
COPY knowledge_base/ ./knowledge_base/
COPY vector_store/ ./vector_store/

# Set Python path
ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1

# Build knowledge base if not present
RUN if [ ! -f ./knowledge_base/raw_chunks/all_chunks.json ]; then \
        python scripts/build_knowledge_base.py; \
    fi

# Build vector store if not present
RUN if [ ! -f ./vector_store/index_metadata.pkl ]; then \
        python scripts/init_vector_store.py; \
    fi

# Expose port
EXPOSE 8003

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8003/health || exit 1

# Run the service
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8003"]
