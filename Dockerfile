FROM python:3.11-slim-bookworm

ARG SUBFINDER_VERSION=2.6.7
ARG TARGETARCH

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    OSINT_DATA_DIR=/data

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      git \
      libimage-exiftool-perl \
      unzip \
    && rm -rf /var/lib/apt/lists/*

# Install ProjectDiscovery subfinder (amd64 / arm64)
RUN ARCH="${TARGETARCH:-amd64}" && \
    curl -fsSL "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_${ARCH}.zip" \
      -o /tmp/subfinder.zip && \
    unzip -q /tmp/subfinder.zip subfinder -d /usr/local/bin && \
    chmod +x /usr/local/bin/subfinder && \
    rm -f /tmp/subfinder.zip

RUN useradd --create-home --shell /bin/bash --uid 1000 osint

WORKDIR /app

COPY app/requirements.txt /app/requirements.txt
RUN pip install --upgrade pip && pip install -r /app/requirements.txt

COPY app/server.py app/investigator.py app/sync_bbot_secrets.py app/entrypoint.sh /app/
COPY app/static /app/static
RUN sed -i 's/\r$//' /app/entrypoint.sh && \
    chmod +x /app/entrypoint.sh && \
    mkdir -p /data/evidence /home/osint/.config/bbot && \
    chown -R osint:osint /app /data /home/osint

USER osint

EXPOSE 8790

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8790/health || exit 1

ENTRYPOINT ["/app/entrypoint.sh"]
