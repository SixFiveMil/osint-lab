# osint-lab

A security-hardened, self-hosted **passive OSINT research stack** packaged with Docker Compose and exposed via both a **REST API (FastAPI)** and a **Model Context Protocol (MCP)** server for AI assistants.

Instead of running a dozen disconnected CLI tools and manually copy-pasting results into notes, `osint-lab` connects free, public-data-only sources into a **2-wave deterministic pivoting engine**, persists every discovered entity into a **SQLite case graph** (with cross-case overlap detection), preserves key web pages with **SHA-256 hashes**, and renders a **zero-hallucination Markdown dossier** with a Mermaid relationship map.

> **Passive & Public Data Only:** `osint-lab` is strictly passive by design. It does not perform active port scanning, credential stuffing, or behind-login scraping, and it does not query grey-market PII brokers or leaked credential dumps.

---

## How It Works (At a Glance)

```mermaid
flowchart LR
    User["Analyst or AI Agent\n(Claude / Cursor / Antigravity)"] -->|"MCP (stdio)"| MCP["FastMCP Bridge\nmcp/osint_mcp_server.py"]
    User -->|"HTTP + Bearer"| API["osint-api\nFastAPI :8790"]
    MCP -->|"HTTP + Bearer"| API

    subgraph Core["osint-api Container"]
        W1["Wave 1: Parallel Collection\nSearXNG · Registries · DNS/RDAP · Email · Handles"]
        Piv["Deterministic Pivot Extractor\nHandles · Domains · Emails · Licenses · LLCs"]
        W2["Wave 2: Bounded Enrichment\nMaigret · Holehe · Domain/TI · Registries"]
        Graph[("SQLite Cache &\nEntity-Pivot Graph")]
        Evid[("SHA-256 Evidence\nArchive Store")]
        Dossier["Deterministic Markdown\nDossier + Mermaid Graph"]

        W1 --> Piv --> W2 --> Graph --> Dossier
        W1 --> Graph
    end

    API --> W1
    API --> Evid
    Core --> SearXNG["SearXNG + Valkey\n(Private Meta-Search)"]
    Core -. "Optional --profile tor" .-> Tor["Client-Only Tor\nSOCKS5 :9050"]
```

Deep dive into how tools inform one another and how reports are built: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**
See a full fictional output report: **[examples/sample_dossier_acme_cyber_holdings.md](examples/sample_dossier_acme_cyber_holdings.md)**
Security model & guardrails: **[SECURITY.md](SECURITY.md)**

---

## Integrated Passive Tools & Sources

| Category | Tools / Public APIs | API Key Needed? |
| :--- | :--- | :--- |
| **Domain & Infra** | DNS (A/AAAA/MX/NS/TXT/SPF/DMARC), RDAP, `crt.sh`, `Subfinder`, Shodan InternetDB, Wayback Machine, `BBOT` (`-rf passive -ef active --no-deps`) | Free / None |
| **Threat Intel** | VirusTotal domain report, AlienVault OTX pulses & passive DNS | Optional free tier |
| **Corporate & Legal** | SEC EDGAR, GLEIF LEI, GitHub Orgs, California DRE licensee lookup, CourtListener federal dockets | Optional free tier (CourtListener) |
| **Person & Identity** | `Maigret` (public handle correlation), `Holehe` (email registration checks), Gravatar, OpenPGP keyserver, GitHub email lookup, XposedOrNot breach metadata | Free / None |
| **Search & Docs** | Bundled private `SearXNG` (dorking), `ExifTool` (SSRF-guarded public PDF/DOCX/image metadata) | Free / None |
| **Evidence & Graph** | Tamper-evident SHA-256 web archiving (optional Tor egress), SQLite entity-pivot graph with cross-case overlap detection | Built-in |

---

## Quick Start (Docker Compose — 2 Minutes)

### 1. Clone and configure `.env`

```bash
git clone https://github.com/SixFiveMil/osint-lab.git
cd osint-lab
cp .env.example .env
```

Generate strong random tokens for `OSINT_LAB_TOKEN` and `SEARXNG_SECRET` in `.env`:

```bash
openssl rand -hex 32
```

*(All third-party OSINT API keys in `.env` are optional — the stack runs 100% keyless out of the box.)*

### 2. Start the stack

```bash
# Core stack: osint-api (127.0.0.1:8790) + internal SearXNG + Valkey
docker compose up -d --build
```

Optional profiles:

```bash
# Add client-only Tor SOCKS5 proxy for Tor-routed evidence archiving / metadata fetches
docker compose --profile tor up -d --build

# Add SpiderFoot Web UI (127.0.0.1:5001)
docker compose --profile spiderfoot up -d --build
```

### 3. Verify health & open the Triage Workbench

```bash
curl -s http://127.0.0.1:8790/health | python3 -m json.tool
```

Open the built-in **HITL Case Triage Workbench** in your browser at `http://127.0.0.1:8790/ui` to review discovered entities, **Confirm / Reject** leads, inject manual offline leads, and trigger a **Deeper Pass** strictly on confirmed entities.

### 4. Run your first 2-wave investigation

```bash
OSINT_LAB_TOKEN="replace-with-your-token"
curl -s -X POST http://127.0.0.1:8790/investigate \
  --oauth2-bearer "$OSINT_LAB_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Example Corp",
    "company": "Example Corp",
    "domain": "example.com",
    "enable_wave2": true
  }' | python3 -c "import sys, json; print(json.load(sys.stdin)['dossier_markdown'])"
```

---

## Connecting an AI Client via MCP

`mcp/osint_mcp_server.py` is a lightweight FastMCP stdio bridge that exposes all `osint-lab` endpoints to **Claude Desktop**, **Cursor**, **Antigravity**, or any MCP-compatible client.

```bash
python3 -m venv mcp/.venv
mcp/.venv/bin/pip install -r mcp/requirements.txt
```

Add the entry from [`mcp/claude_desktop_config.example.json`](mcp/claude_desktop_config.example.json) to your MCP client configuration, and optionally load [`prompts/osint-analyst.md`](prompts/osint-analyst.md) as your analyst system prompt.

---

## API Reference (Summary)

All endpoints except `GET /health` require a bearer token. Interactive OpenAPI docs are available locally at `http://127.0.0.1:8790/docs`.

| Method & Path | Purpose |
| :--- | :--- |
| `GET /health` | Service version, binary checks, Tor availability, SQLite cache & graph counts |
| `POST /investigate` | 2-wave deterministic pivot investigation + SQLite graph + Markdown dossier |
| `POST /domain` | Passive domain intel (DNS/SPF/DMARC, RDAP, crt.sh, Subfinder, InternetDB, Wayback, VT/OTX) |
| `POST /company` | Corporate profile (SEC EDGAR, GLEIF LEI, GitHub orgs, SearXNG dorks, optional domain) |
| `POST /recon/bbot` | Strictly passive recursive BBOT recon (`-rf passive -ef active --no-deps`) |
| `POST /registry/corporate` | GLEIF LEI, SEC EDGAR, and optional CourtListener federal dockets |
| `POST /registry/ca-dre` | California Department of Real Estate public licensee lookup |
| `POST /person/handles` | `Maigret` public username correlation |
| `POST /person/email` | Gravatar, OpenPGP, GitHub, XposedOrNot metadata, and `Holehe` |
| `POST /person/phone` | Offline `phonenumbers` parsing (E.164, carrier, line type, region) + SearXNG public mentions |
| `POST /location/address` | OSM Nominatim, U.S. Census County/FIPS, virtual-office detection, and co-located LLC dork |
| `POST /infra/ip` | Global IP/ASN intel via Shodan InternetDB, ARIN RDAP, and RIPEstat BGP |
| `POST /dork` | Targeted search query via bundled SearXNG |
| `POST /doc/metadata` | SSRF-guarded `ExifTool` metadata extraction from public documents |
| `POST /evidence/archive` | SHA-256 tamper-evident webpage snapshot into `/data/evidence` |
| `POST /graph/record` | Upsert entities & edges into the SQLite case graph |
| `GET /graph/case/{case_id}` | Fetch case entities, edges, cross-case overlaps, and safe Mermaid flowchart |
| `GET /cases` | List all cases with confirmed, unverified, and rejected entity counts |
| `GET /case/{case_id}` | Full case triage detail, entities with verdicts, Mermaid graph, and dossier |
| `POST /case/{case_id}/triage` | Confirm/reject/annotate entities or inject manual confirmed leads |
| `POST /case/{case_id}/deepen` | Run targeted deeper passive pass exclusively on confirmed entities |
| `GET /ui` | Built-in XSS-safe single-page Case Triage Workbench |

---

## Running Tests Locally

```bash
python3 -m venv .venv
.venv/bin/pip install -r app/requirements.txt pytest
pytest -v
```

---

## Legal & Ethical Use

This repository is intended solely for authorized security research, due diligence, threat intelligence, and educational homelab use against publicly accessible data. You are responsible for complying with applicable laws, terms of service, and privacy regulations in your jurisdiction.

## License

[MIT](LICENSE)
