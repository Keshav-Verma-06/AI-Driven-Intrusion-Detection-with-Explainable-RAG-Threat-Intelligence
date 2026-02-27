# Dockerfile for Module 2: Feature Engineering Service
# 
# This container runs the streaming feature engine that:
# - Consumes logs from Kafka
# - Computes real-time features using sliding windows
# - Saves features to Parquet for batch training
# - Optionally sends features to Kafka for real-time inference

FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY app/ ./app/
COPY scripts/ ./scripts/

# Create data directory
RUN mkdir -p /app/data

# Set Python path
ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1

# Default environment variables
ENV KAFKA_BOOTSTRAP_SERVERS=kafka:9092
ENV KAFKA_INPUT_TOPIC=normalized_logs
ENV KAFKA_OUTPUT_TOPIC=ready_for_model
ENV DATA_DIR=/app/data
ENV LOG_LEVEL=INFO

# Health check - verify Python and dependencies
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD python -c "import aiokafka; import pandas; import numpy; print('healthy')" || exit 1

# Run the stream processor
CMD ["python", "-m", "app.stream_processor", "--kafka-servers", "kafka:9092", "--data-dir", "/app/data"]
