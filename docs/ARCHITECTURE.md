# Architecture: Cross-Tool Pivoting & Deterministic Dossiers

Most DIY OSINT setups suffer from two problems:

1. **Tool silos:** You run `subfinder`, `maigret`, `holehe`, `crt.sh`, and search engines separately, then manually hunt for connections between their outputs.
2. **LLM hallucination in reports:** If you dump raw JSON from 10 tools into an LLM and ask for a report, the model will occasionally invent URLs, merge two different people with the same name, or obey prompt-injection text hidden inside a scraped bio or PDF.

`osint-lab` solves both problems by separating **deterministic collection, pivoting, graphing, and report rendering** (in Python) from **optional human/AI analysis** (via MCP).

---

## 1. System Topology

```mermaid
flowchart TB
    subgraph Clients["Analyst / AI Layer"]
        CLI["curl / Python / OpenAPI"]
        Agent["AI Agent (Claude / Cursor / Antigravity)"]
        MCP["FastMCP Bridge\nmcp/osint_mcp_server.py"]
        Agent --> MCP
    end

    subgraph Docker["Docker Compose Network (osint-net)"]
        API["osint-api (FastAPI)\n127.0.0.1:8790"]
        SX["SearXNG\n(internal :8080)"]
        VK["Valkey\n(internal :6379)"]
        TOR["Tor Client\n(--profile tor, :9050)"]
        SF["SpiderFoot UI\n(--profile spiderfoot, 127.0.0.1:5001)"]

        API --> SX --> VK
        API -. "optional use_tor=true" .-> TOR
    end

    subgraph Storage["Persistent Volume (./data)"]
        DB[("cache.db\nSQLite Cache + Entity Graph")]
        EV[("evidence/\nSHA-256 Snapshots + Manifests")]
    end

    CLI --> API
    MCP --> API
    API --> DB
    API --> EV
```

### Design Principles
- **Localhost-only by default:** Only `127.0.0.1:8790` (and optionally `127.0.0.1:5001`) is published to the host. SearXNG, Valkey, and Tor stay strictly inside the private `osint-net` bridge.
- **24-hour SQLite response cache:** Identical passive lookups are cached in `cache.db` (configurable via `OSINT_CACHE_TTL`) to avoid hammering free public APIs and to speed up iterative investigations.
- **Non-root execution:** `osint-api` runs as an unprivileged `osint` user (`uid 1000`) with `no-new-privileges:true`.

---

## 2. How Tools Inform One Another (The 2-Wave Feedback Loop)

The `/investigate` endpoint (`app/server.py` + `app/investigator.py`) executes a bounded **3-stage pipeline**:

```mermaid
flowchart TD
    Seed["Seed Input\n(name, optional company / domain / email / username / license)"]

    subgraph Wave1["Wave 1: Parallel Seed Collection"]
        W1_SX["SearXNG Dorks\n(Name + Company + Social/Legal Keywords)"]
        W1_Corp["Corporate Registries\n(GLEIF LEI, SEC EDGAR, CourtListener)"]
        W1_Dom["Passive Domain Intel\n(DNS/SPF/DMARC, RDAP, crt.sh, InternetDB, Wayback, VT/OTX)"]
        W1_Em["Email Footprint\n(Gravatar, OpenPGP, GitHub, XposedOrNot, Holehe)"]
        W1_Hdl["Handle Correlation\n(Maigret top 100)"]
        W1_DRE["CA DRE License Lookup"]
    end

    subgraph Pivot["Deterministic Pivot Extraction (_extract_pivots)"]
        P_H["Social URLs + Gravatar/GitHub -> New Handles (max 2)"]
        P_D["Web Hits + Email Domains -> Non-Generic Domains (max 2)"]
        P_E["Web Snippets -> New Emails (max 2)"]
        P_L["Web Snippets -> CA DRE License #s (max 2)"]
        P_C["Web Snippets + DRE Brokerage -> LLC / Inc Entities (max 2)"]
    end

    subgraph Wave2["Wave 2: Bounded Enrichment"]
        W2_Run["Run Targeted Passive Tools\non Newly Discovered Pivots Only"]
    end

    subgraph Wave3["Wave 3: Graph Persistence & Dossier Rendering"]
        SQLite[("SQLite Entity-Pivot Graph\n+ Cross-Case Overlap Check")]
        Render["Deterministic Markdown Dossier\n+ Sanitized Mermaid Flowchart"]
    end

    Seed --> Wave1
    Wave1 --> Pivot
    Pivot --> Wave2
    Wave1 --> Wave3
    Wave2 --> Wave3
    SQLite --> Render
```

### Concrete Cross-Tool Pivot Examples

| Discovered in Wave 1 | Extracted By | Triggers in Wave 2 |
| :--- | :--- | :--- |
| SearXNG returns `https://github.com/jvance_sec` or Gravatar returns `preferredUsername: jvance_sec` | `RE_SOCIAL_HANDLE` + `BAD_HANDLES` filter | `osint_person_handles("jvance_sec")` via Maigret |
| Email `jordan@acmecyberholdings.example` or web hit on a company site | `_base_domain()` + `GENERIC_DOMAINS` filter | `osint_domain_passive("acmecyberholdings.example")` (DNS/SPF/DMARC, RDAP, crt.sh, InternetDB, Wayback, VT/OTX) |
| Web snippet mentions `DRE #01987654` | `RE_DRE_NUM` | `osint_ca_dre_lookup("01987654")` |
| CA DRE record lists a supervising brokerage `Pacific Coast Realty Inc.` or snippet mentions `Acme Cyber Holdings LLC` | `RE_ENTITY_CORP` | `osint_corporate_registry("Acme Cyber Holdings LLC")` (GLEIF, SEC EDGAR, CourtListener) |
| Web snippet contains a public contact email | `RE_EMAIL_TEXT` | `osint_email_footprint(...)` (Gravatar, OpenPGP, GitHub, XposedOrNot, Holehe) |

### Preventing Pivot Explosion & Noise
Unbounded recursive pivoting quickly degenerates into investigating `linkedin.com` or `gmail.com`. `app/investigator.py` enforces three hard guardrails:
1. **Generic-domain denylist (`GENERIC_DOMAINS`):** Major social networks, search engines, news sites, data brokers, and government portals are never treated as target domains.
2. **Bad-handle denylist (`BAD_HANDLES`):** URL path segments like `/in`, `/p`, `/reel`, `/company`, `/about`, `/orgs` are discarded before handle pivoting.
3. **Strict per-category caps:** Wave 2 is capped at at most 2 new handles, 2 new domains, 2 new emails, 2 new licenses, and 2 new corporate entities, and never recurses into Wave 3. Every pivot is recorded in `pivot_log` with the exact reason it was triggered.

---

## 3. Entity-Pivot Graph & Cross-Case Overlap Detection

Every investigation persists normalized entities and directed edges into SQLite (`cache.db`):

- **`entities` table:** `(id, entity_type, value, first_seen, last_seen)` — unique on `(entity_type, value)`.
- **`case_entities` table:** maps `case_id` ↔ `entity_id` with `source` and `notes`.
- **`edges` table:** `(case_id, src_id, dst_id, relation, source, created_at)` — tracks provenance (e.g., `seed`, `osint_domain_passive`, `osint_corporate_registry`).

When `GET /graph/case/{case_id}` runs, it executes a cross-case join across `case_entities`:
- If a domain, email, handle, license, or corporate entity from **Case B** also appeared in **Case A**, `cross_case_overlaps` surfaces the exact shared entity and the list of other case IDs.
- All Mermaid node labels pass through `_mermaid_safe_label()` to strip quotes, brackets, semicolons, and newlines so untrusted external strings cannot break or inject into the Mermaid diagram.

---

## 4. Tamper-Evident Evidence Archiving

Before an analyst contacts a subject or reports an issue, public web pages can change or disappear. `POST /evidence/archive`:
1. Validates the URL against the SSRF guard (`validate_public_url()` — rejects non-HTTP(S), localhost/internal domains, and any DNS resolution returning non-global IPs).
2. Enforces a 500 MiB total archive quota and 500 MiB minimum free disk space check.
3. Downloads the page (optionally over Tor SOCKS5) with a strict byte ceiling.
4. Writes the raw body + a JSON metadata manifest containing `url`, `final_url`, `status_code`, `retrieved_at_utc`, `sha256`, and `via_tor` under `/data/evidence/<case_id>/`.

---

## 5. Deterministic Final Reports (Zero-Hallucination Dossiers)

`_render_dossier_markdown()` in `app/investigator.py` builds the final Markdown report directly from structured tool outputs — **no LLM is in the loop during report assembly**.

Every dossier contains six standardized sections:
1. **Executive Summary & Pivot Trail** — exact seeds checked + Wave 1 → Wave 2 automatic pivot log.
2. **Official Court, Regulatory & Corporate Records** — tabular summary of CourtListener, GLEIF LEI, SEC EDGAR, and CA DRE hits.
3. **Person Footprint (Web, Handles & Email)** — deduplicated SearXNG hits, Maigret handle matches (explicitly flagged as *unverified until corroborated*), and email checks.
4. **Infrastructure & Threat-Intel Matrix** — RDAP dates/nameservers, A/MX/SPF/DMARC (with automated RFC 7208 multi-SPF and invalid-DMARC warnings), VirusTotal, OTX, Shodan InternetDB, `crt.sh` subdomains, and Wayback snapshot range.
5. **Entity Relationship & Cross-Case Pivot Graph** — cross-case overlap count + sanitized `mermaid` flowchart.
6. **Blind Spots & Verification Notes** — explicit reminders of what passive public sources do *not* cover (e.g., county-level superior courts) and how to archive key URLs.

When used with an AI assistant over MCP (`prompts/osint-analyst.md`), the AI invokes `osint_investigate`, reads the deterministic dossier, and adds analyst-level synthesis or follow-up recommendations without ever risking fabricated citations.
