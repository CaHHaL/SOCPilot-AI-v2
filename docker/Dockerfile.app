# syntax=docker/dockerfile:1
# SOCPilot "engine" image: webhook server + investigation workflow + CLI.
# Multi-stage: build tools and pip caches never reach the runtime image.

FROM python:3.12-slim AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# CPU-only PyTorch: ~200 MB instead of ~2.5 GB with CUDA wheels. The embedding model is tiny.
RUN pip install torch --index-url https://download.pytorch.org/whl/cpu
COPY requirements.txt .
RUN pip install -r requirements.txt

# Bake the embedding model into the image so pods don't download it on every start.
ENV HF_HOME=/opt/hf
ARG EMBEDDING_MODEL=all-MiniLM-L6-v2
RUN python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('${EMBEDDING_MODEL}')"


FROM python:3.12-slim AS runtime
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/venv/bin:$PATH" HF_HOME=/opt/hf \
    REPORTS_DIR=/data/reports CHROMA_PERSIST_DIR=/data/chroma

# Non-root user. Fixed UID so Kubernetes fsGroup / volume permissions are predictable.
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin socpilot \
 && mkdir -p /data/reports /data/chroma && chown -R 10001:10001 /data
COPY --from=builder /opt/venv /opt/venv
COPY --from=builder --chown=10001:10001 /opt/hf /opt/hf

WORKDIR /app
COPY --chown=10001:10001 main.py siem_server.py setup_rag.py ./
COPY --chown=10001:10001 socpilot ./socpilot
COPY --chown=10001:10001 integrations ./integrations

USER 10001
EXPOSE 8000
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=4).status==200 else 1)"
CMD ["uvicorn", "siem_server:app", "--host", "0.0.0.0", "--port", "8000"]
