# ─────────────────────────────────────────────────────────────────────────────
# OSINT-AI Platform — Docker Image
# Python deps come from the HOST sf_venv (mounted at runtime), so we skip
# pip install here. The image only carries system-level tools.
# ─────────────────────────────────────────────────────────────────────────────

# Match the Python version of your sf_venv (you have 3.13 .pyc files)
FROM python:3.13-slim

# ── System-level tools required by OSINT tools ────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
        # Network / recon
        nmap whois dnsutils curl wget \
        # Crypto / TLS
        libssl-dev libffi-dev \
        # Tor (for darkweb module)
        tor \
        # Playwright system deps (for lenso_scraper etc.)
        libnss3 libatk1.0-0 libatk-bridge2.0-0 libcups2 \
        libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 \
        libxfixes3 libxrandr2 libgbm1 libasound2 \
        # Misc
        git \
    && rm -rf /var/lib/apt/lists/*

# ── Working directory ─────────────────────────────────────────────────────────
WORKDIR /app

# ── Copy project source (sf_venv excluded via .dockerignore) ──────────────────
COPY . .

# ── Copy & chmod entrypoint while still root ──────────────────────────────────
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# ── Dirs that are bind-mounted at runtime ────────────────────────────────────
RUN mkdir -p reports logs

# ── Non-root user ─────────────────────────────────────────────────────────────
RUN useradd -m -u 1000 osint && chown -R osint:osint /app
USER osint

# ── The venv site-packages are injected via PYTHONPATH in docker-compose ──────
# (see docker-compose.yml → environment → PYTHONPATH)

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD curl -f http://localhost:5000/ || exit 1

CMD ["/entrypoint.sh"]
