# ============================================================================
# Network Intrusion Detection System - Production Dockerfile
# ============================================================================
# Multi-stage build for optimized container size
# Based on Python 3.11 slim image for security and performance
# ============================================================================

# Stage 1: Builder
FROM python:3.11-slim AS builder

WORKDIR /app

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for layer caching
COPY requirements.txt .

# Install Python dependencies to a virtual environment
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt


# Stage 2: Production
FROM python:3.11-slim AS production

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    MODELS_DIR=/app/models/latest \
    HOST=0.0.0.0 \
    PORT=8000 \
    DETECTION_THRESHOLD=0.5

WORKDIR /app

# Create non-root user for security
RUN groupadd --gid 1000 appuser && \
    useradd --uid 1000 --gid 1000 --shell /bin/bash --create-home appuser

# Copy virtual environment from builder
COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Copy application code
COPY --chown=appuser:appuser src/ /app/src/
COPY --chown=appuser:appuser api/ /app/api/
COPY --chown=appuser:appuser static/ /app/static/
COPY --chown=appuser:appuser models/latest/ /app/models/latest/

# Create necessary directories
RUN mkdir -p /app/models/latest /app/results /app/logs && \
    chown -R appuser:appuser /app

# Switch to non-root user
USER appuser

# Expose port
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

# Default command - run the API server
CMD ["python", "-m", "uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]


# ============================================================================
# Additional targets for different use cases
# ============================================================================

# Training target
FROM production AS trainer

USER root

# Copy training data
COPY --chown=appuser:appuser data/ /app/data/

USER appuser

# Override command for training
CMD ["python", "src/train.py", "--data", "data/Train_data.csv", "--models-dir", "models"]


# Evaluation target
FROM production AS evaluator

USER appuser

CMD ["python", "src/evaluate.py", "--data", "data/Train_data.csv", "--models-dir", "models"]
