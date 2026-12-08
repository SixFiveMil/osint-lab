#!/usr/bin/env python3
"""FastMCP stdio bridge for osint-lab.

Connects MCP-compatible AI clients (Claude Desktop, Cursor, Antigravity, etc.)
to a running osint-lab FastAPI instance over HTTP + Bearer auth.

Environment variables:
  OSINT_API_URL   Base URL of osint-api (default: http://127.0.0.1:8790)
  OSINT_LAB_TOKEN Bearer token matching osint-api's OSINT_LAB_TOKEN
"""

from __future__ import annotations

import os
from typing import Any, Optional

import httpx
from mcp.server.fastmcp import FastMCP

OSINT_API_URL = os.environ.get("OSINT_API_URL", "http://127.0.0.1:8790").rstrip("/")
OSINT_LAB_TOKEN = os.environ.get("OSINT_LAB_TOKEN", "").strip()

mcp = FastMCP("osint-lab")


def _headers() -> dict[str, str]:
    headers = {"Accept": "application/json"}
    if OSINT_LAB_TOKEN:
        headers["Authorization"] = f"Bearer {OSINT_LAB_TOKEN}"
    return headers


async def _get(path: str, timeout: float = 30.0) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.get(f"{OSINT_API_URL}{path}", headers=_headers())
        resp.raise_for_status()
        return resp.json()


async def _post(path: str, payload: dict[str, Any], timeout: float = 120.0) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(f"{OSINT_API_URL}{path}", json=payload, headers=_headers())
        resp.raise_for_status()
        return resp.json()


@mcp.tool()
async def osint_health() -> dict[str, Any]:
    """Check osint-lab API health, installed tools, Tor availability, and SQLite graph stats."""
    return await _get("/health", timeout=15.0)


@mcp.tool()
async def osint_investigate(
    name: str,
    company: Optional[str] = None,
    domain: Optional[str] = None,
    email: Optional[str] = None,
    username: Optional[str] = None,
    license_id: Optional[str] = None,
    case_id: Optional[str] = None,
    enable_wave2: bool = True,
) -> dict[str, Any]:
    """Run the 2-wave deterministic OSINT pivot investigation and generate a Markdown dossier.

    Wave 1 runs parallel passive queries; pivot extraction discovers new handles,
    domains, emails, CA DRE licenses, and corporate entities; Wave 2 enriches those
    discoveries; Wave 3 persists the entity graph to SQLite and renders a zero-hallucination
    Markdown dossier with a Mermaid relationship diagram.
    """
    payload = {
        "name": name,
        "company": company,
        "domain": domain,
        "email": email,
        "username": username,
        "license_id": license_id,
        "case_id": case_id,
        "enable_wave2": enable_wave2,
    }
    return await _post("/investigate", payload, timeout=180.0)


@mcp.tool()
async def osint_domain_passive(domain: str, use_subfinder: bool = True) -> dict[str, Any]:
    """Passive domain intelligence: DNS/SPF/DMARC, RDAP, crt.sh, Subfinder, Shodan InternetDB, Wayback, optional VT/OTX."""
    return await _post("/domain", {"domain": domain, "use_subfinder": use_subfinder}, timeout=90.0)


@mcp.tool()
async def osint_company_profile(name: str, domain: Optional[str] = None) -> dict[str, Any]:
    """Passive company profile via SEC EDGAR, GLEIF LEI, GitHub orgs, SearXNG dorks, and optional domain intel."""
    return await _post("/company", {"name": name, "domain": domain}, timeout=90.0)


@mcp.tool()
async def osint_bbot_passive(domain: str, timeout_seconds: int = 120) -> dict[str, Any]:
    """Run Black Lantern Security BBOT in strictly passive mode (-rf passive -ef active --no-deps)."""
    return await _post(
        "/recon/bbot",
        {"domain": domain, "timeout_seconds": timeout_seconds},
        timeout=float(timeout_seconds + 30),
    )


@mcp.tool()
async def osint_corporate_registry(name: str) -> dict[str, Any]:
    """Query GLEIF LEI, SEC EDGAR, and optional CourtListener federal dockets for an entity name."""
    return await _post("/registry/corporate", {"name": name}, timeout=60.0)


@mcp.tool()
async def osint_ca_dre_lookup(license_id: str) -> dict[str, Any]:
    """Query the public California Department of Real Estate (CA DRE) licensee database."""
    return await _post("/registry/ca-dre", {"license_id": license_id}, timeout=45.0)


@mcp.tool()
async def osint_person_handles(username: str, top_sites: int = 150) -> dict[str, Any]:
    """Correlate a public handle across top public sites using Maigret."""
    return await _post("/person/handles", {"username": username, "top_sites": top_sites}, timeout=120.0)


@mcp.tool()
async def osint_email_footprint(email: str, run_holehe: bool = True) -> dict[str, Any]:
    """Passive email footprint: Gravatar, OpenPGP keyserver, GitHub, XposedOrNot metadata, and Holehe."""
    return await _post("/person/email", {"email": email, "run_holehe": run_holehe}, timeout=90.0)


@mcp.tool()
async def osint_phone_lookup(phone: str, default_region: str = "US") -> dict[str, Any]:
    """Passive phone number intelligence: E.164/line-type/carrier/region parsing + SearXNG public mention dorks."""
    return await _post("/person/phone", {"phone": phone, "default_region": default_region}, timeout=45.0)


@mcp.tool()
async def osint_address_lookup(address: str) -> dict[str, Any]:
    """Passive address intelligence: OSM Nominatim, U.S. Census county/FIPS, virtual-office flags, and co-located LLC search."""
    return await _post("/location/address", {"address": address}, timeout=45.0)


@mcp.tool()
async def osint_ip_intel(ip: str) -> dict[str, Any]:
    """Passive global IP/ASN intelligence: Shodan InternetDB, ARIN RDAP, and RIPEstat BGP prefix/ASN."""
    return await _post("/infra/ip", {"ip": ip}, timeout=45.0)


@mcp.tool()
async def osint_dork_search(query: str, max_results: int = 8) -> dict[str, Any]:
    """Run a targeted search query via the bundled private SearXNG instance."""
    return await _post("/dork", {"query": query, "max_results": max_results}, timeout=45.0)


@mcp.tool()
async def osint_doc_metadata(url: str, use_tor: bool = False) -> dict[str, Any]:
    """SSRF-guarded download and ExifTool metadata extraction for a public PDF/DOCX/image URL."""
    return await _post("/doc/metadata", {"url": url, "use_tor": use_tor}, timeout=60.0)


@mcp.tool()
async def osint_archive_url(url: str, case_id: str, use_tor: bool = False) -> dict[str, Any]:
    """Preserve a tamper-evident SHA-256 hashed snapshot of a public webpage into the isolated evidence store."""
    return await _post(
        "/evidence/archive",
        {"url": url, "case_id": case_id, "use_tor": use_tor},
        timeout=60.0,
    )


@mcp.tool()
async def osint_graph_record(
    case_id: str,
    entities: list[dict[str, Any]],
    edges: list[dict[str, Any]],
) -> dict[str, Any]:
    """Record verified entities and edges into the SQLite entity-pivot graph."""
    return await _post(
        "/graph/record",
        {"case_id": case_id, "entities": entities, "edges": edges},
        timeout=30.0,
    )


@mcp.tool()
async def osint_case_graph(case_id: str) -> dict[str, Any]:
    """Retrieve a case's entities, edges, cross-case overlaps, and safe Mermaid flowchart."""
    return await _get(f"/graph/case/{case_id}", timeout=30.0)


@mcp.tool()
async def osint_list_cases() -> dict[str, Any]:
    """List all OSINT cases with confirmed, unverified, and rejected entity counts."""
    return await _get("/cases", timeout=30.0)


@mcp.tool()
async def osint_get_case(case_id: str) -> dict[str, Any]:
    """Get full case triage detail, entities with verdict status, Mermaid graph, and latest dossier."""
    return await _get(f"/case/{case_id}", timeout=30.0)


@mcp.tool()
async def osint_triage_case(
    case_id: str,
    updates: Optional[list[dict[str, Any]]] = None,
    add_entities: Optional[list[dict[str, Any]]] = None,
    add_edges: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """Confirm, reject, or annotate existing entities/profiles, inject manual leads, or link two entities (e.g. same_person_as)."""
    return await _post(
        f"/case/{case_id}/triage",
        {
            "updates": updates or [],
            "add_entities": add_entities or [],
            "add_edges": add_edges or [],
        },
        timeout=30.0,
    )


@mcp.tool()
async def osint_deepen_case(
    case_id: str,
    run_subfinder: bool = True,
    run_bbot: bool = False,
    archive_urls: bool = False,
    maigret_top_sites: int = 250,
    include_already_deepened: bool = False,
) -> dict[str, Any]:
    """Run a targeted deeper passive wave exclusively on analyst-confirmed entities (suppressing rejected false positives)."""
    return await _post(
        f"/case/{case_id}/deepen",
        {
            "run_subfinder": run_subfinder,
            "run_bbot": run_bbot,
            "archive_urls": archive_urls,
            "maigret_top_sites": maigret_top_sites,
            "include_already_deepened": include_already_deepened,
        },
        timeout=180.0,
    )


if __name__ == "__main__":
    mcp.run()
