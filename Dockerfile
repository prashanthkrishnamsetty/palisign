FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY palisign/ palisign/
RUN pip install --no-cache-dir .

COPY policies/ policies/
COPY registries/ registries/

ENV PALISIGN_POLICY=/app/policies/default.yaml \
    PALISIGN_REGISTRY_DIR=/app/registries \
    PALISIGN_EVIDENCE_LOG=/data/evidence.log

VOLUME /data
EXPOSE 8400
CMD ["uvicorn", "palisign.server:app", "--host", "0.0.0.0", "--port", "8400"]
