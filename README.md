# OSINT AI Platform

**OSINT AI Platform** is an AI-powered open-source intelligence system built on a multi-agent architecture. It collects and analyses data from the surface web, social media, dark web, and specialised OSINT tools, then generates structured intelligence reports per target (person, email, phone, IP, domain, or username).

The platform uses **Google Gemini** as its core reasoning engine, **FastAPI** as the backend, a **Flask** web interface, and **SpiderFoot** as an integrated recon engine — all orchestrated through Docker.

### Architecture

- **Multi-agent system** — supervisor_agent + {Classifier , Planner , Executor , Analyst , Synthesizer , Reporter}
- **OSINT tool coverage** — network recon, email lookup, username search, phone intelligence, geolocation, image EXIF, dark web (via Tor), and document analysis
- **SpiderFoot integration** — runs as a dedicated container reachable at `http://spiderfoot:5001`
- **Tor built-in** — the main container starts a Tor daemon at launch for anonymous dark web queries

---

## Requirements

- Windows 10/11 with **WSL2**
- **Docker Desktop** with WSL2 backend

### 1 — Install WSL2

Open PowerShell as Administrator:

```powershell
wsl --install
```

Restart your PC when prompted. After reboot, a Ubuntu terminal will open — set a username and password.

Verify:
```powershell
wsl --list --verbose
# NAME      STATE   VERSION
# Ubuntu    Running 2        ← must be version 2
```

### 2 — Install Docker Desktop

Download from https://www.docker.com/products/docker-desktop and install.

After installation, enable WSL2 integration:

> Docker Desktop → Settings → Resources → WSL Integration → Enable for your distro → Apply & Restart

Verify from your WSL terminal:
```bash
docker --version
docker compose version
```

---

## Setup

### 3 — Configure API keys

```bash
cp .env.example .env
# Edit .env and fill in your keys:
# GEMINI_API_KEY, SHODAN_API_KEY , etc.
```

---

## Running the Platform

Open a **WSL terminal**, navigate to the project root, activate the venv, and start Docker:

```bash
git clone https://github.com/AHMEDMA02/OSINT_AI.git
cd OSINT_AI

source sf_venv/bin/activate

docker compose up --build
```

On first run the build takes ~2–3 minutes. Subsequent starts are instant:

```bash
docker compose up
```

### Services

| Service       | URL                        | Description                  |
|---------------|----------------------------|------------------------------|
| OSINT-AI      | http://localhost:5000       | Main platform interface      |
| SpiderFoot    | http://localhost:5001       | SpiderFoot recon engine UI   |



## Common Commands

```bash
# Start 
docker compose up

# Stop
docker compose down

# Rebuild after code changes
docker compose up --build

# Open a shell inside the container
docker exec -it osint-ai bash
```
