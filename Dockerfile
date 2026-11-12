FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    tzdata \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY keys/ ./keys/
COPY src/ ./src/

RUN useradd -m -u 10001 -s /usr/sbin/nologin appuser && \
    mkdir -p /var/lib/cbg-connector && \
    chown -R appuser:appuser /app /var/lib/cbg-connector

USER appuser

CMD ["python", "-m", "src.runner"]
