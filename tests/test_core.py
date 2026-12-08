"""Unit tests for osint-lab security guardrails, pivot extraction, and dossier rendering."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

# Configure isolated temp data dir before importing app.server
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "app"))

os.environ.setdefault("OSINT_LAB_TOKEN", "test-token-for-unit-tests")


def test_ssrf_blocks_local_and_private_targets(tmp_path, monkeypatch):
    monkeypatch.setenv("OSINT_DATA_DIR", str(tmp_path))
    from app.server import validate_public_url

    blocked_urls = [
        "file:///etc/passwd",
        "ftp://example.com/file.pdf",
        "http://localhost/admin",
        "http://127.0.0.1:8080/secret",
        "http://192.168.1.1/",
        "http://10.0.0.1/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://searxng.internal:8080/",
        "http://printer.local/",
    ]
    for url in blocked_urls:
        with pytest.raises(ValueError):
            validate_public_url(url)


def test_input_regexes_block_flag_injection_and_traversal():
    from app.server import RE_CA_DRE, RE_CASE_SLUG, RE_DOMAIN, RE_EMAIL, RE_HANDLE

    # Leading '-' flag injection must fail
    assert not RE_HANDLE.match("-rf")
    assert not RE_HANDLE.match("--version")
    assert not RE_DOMAIN.match("-example.com")
    assert not RE_CASE_SLUG.match("-case1")

    # Path traversal must fail
    assert not RE_CASE_SLUG.match("../etc/passwd")
    assert not RE_CASE_SLUG.match("case/../../bad")

    # Valid inputs pass
    assert RE_HANDLE.match("jvance_sec")
    assert RE_DOMAIN.match("acmecyberholdings.example")
    assert RE_EMAIL.match("jordan@acmecyberholdings.example")
    assert RE_CASE_SLUG.match("20261208_acme_case")
    assert RE_CA_DRE.match("01987654")
    assert not RE_CA_DRE.match("abc12345")


def test_mermaid_label_sanitization():
    from app.server import _mermaid_safe_label

    raw = 'Evil"] --> n2["Injected\n%%comment; `backtick`'
    cleaned = _mermaid_safe_label(raw)
    for forbidden in ('"', "[", "]", ";", "`", "\n", "%%"):
        assert forbidden not in cleaned


def test_pivot_extraction_filters_generic_and_caps_results():
    from app.investigator import _extract_pivots
    from app.server import RE_DOMAIN, RE_EMAIL, RE_HANDLE

    web_hits = [
        {
            "title": "Jordan Vance GitHub",
            "url": "https://github.com/jvance-sec",
            "snippet": "Contact jordan@acmecyberholdings.example or DRE #01987654 at Vance Advisory Group LLC.",
        },
        {
            "title": "LinkedIn Generic Path",
            "url": "https://www.linkedin.com/in/company",  # 'company' is in BAD_HANDLES
            "snippet": "Visit https://linkedin.com and https://vanceadvisory.example/talks",
        },
        {
            "title": "Unrelated LinkedIn Result",
            "url": "https://www.linkedin.com/in/random-stranger-999",
            "snippet": "Some other person returned by a broad search query.",
        },
        {
            "title": "Custom Site",
            "url": "https://vanceadvisory.example/about",
            "snippet": "Founded by Jordan Vance.",
        },
    ]

    pivots = _extract_pivots(
        seed_name="Jordan Vance",
        seed_company="Acme Cyber Holdings LLC",
        seed_domains={"acmecyberholdings.example"},
        seed_emails=set(),
        seed_handles=set(),
        seed_dres=set(),
        web_hits=web_hits,
        email_results=[],
        domain_results=[],
        dre_results=[],
        re_handle=RE_HANDLE,
        re_domain=RE_DOMAIN,
        re_email=RE_EMAIL,
    )

    handles = [h for h, _ in pivots["handles"]]
    domains = [d for d, _ in pivots["domains"]]
    emails = [e for e, _ in pivots["emails"]]
    dres = [r for r, _ in pivots["ca_dre"]]
    companies = [c for c, _ in pivots["companies"]]

    assert "jvance-sec" in handles
    assert "company" not in handles
    assert "random-stranger-999" not in handles
    assert "vanceadvisory.example" in domains
    assert "linkedin.com" not in domains
    assert "github.com" not in domains
    assert "acmecyberholdings.example" not in domains  # already seeded
    assert "jordan@acmecyberholdings.example" in emails
    assert "01987654" in dres
    assert "Vance Advisory Group LLC" in companies


def test_deterministic_dossier_rendering_includes_rfc7208_warning():
    from app.investigator import _render_dossier_markdown

    md = _render_dossier_markdown(
        target_title="Jordan Vance (Acme Cyber Holdings LLC)",
        case_id="20261208_test",
        today="2026-12-08",
        tools_run=["osint_dork_search", "osint_domain_passive"],
        pivot_log=["Domain `vanceadvisory.example` -> ran `osint_domain_passive` (Web mention)"],
        web_hits=[],
        corp_results=[],
        dre_results=[],
        handle_results=[],
        email_results=[],
        domain_results=[
            {
                "domain": "vanceadvisory.example",
                "rdap": {"events": {"registration": "2020-01-01"}, "nameservers": ["ns1.example.net"]},
                "dns": {
                    "A": ["198.51.100.88"],
                    "MX": ["10 mx.vanceadvisory.example."],
                    "TXT": [
                        "v=spf1 include:_spf.google.com ~all",
                        "v=spf1 include:spf.protection.outlook.com ~all",
                    ],
                    "DMARC": [],
                },
                "virustotal": {"configured": False},
                "otx": {"configured": False},
                "shodan_internetdb": [],
                "subdomains": ["vanceadvisory.example"],
                "wayback": {"snapshot_sample_count": 0},
            }
        ],
        mermaid_graph='flowchart LR\n  n1["Person: Jordan Vance"]',
        overlaps=[],
    )

    assert "## 1. Executive Summary & Pivot Trail" in md
    assert "## 4. Infrastructure & Threat-Intel Matrix" in md
    assert "RFC 7208 PermError" in md
    assert "```mermaid" in md
    assert "CT 206" not in md


def test_fastapi_health_and_bearer_auth():
    from fastapi.testclient import TestClient

    from app.server import app

    client = TestClient(app)

    # /health is unauthenticated
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert "version" in body

    # Operational endpoints require valid Bearer token
    r_missing = client.post("/dork", json={"query": "example"})
    assert r_missing.status_code == 401

    r_wrong = client.post(
        "/dork",
        json={"query": "example"},
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert r_wrong.status_code == 403


def test_case_triage_workflow_mermaid_and_ui(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    import app.server as srv

    monkeypatch.setattr(srv, "CACHE_DB_PATH", tmp_path / "triage_test.db")
    monkeypatch.setattr(srv, "EVIDENCE_ROOT", tmp_path / "evidence")
    srv._init_db()

    client = TestClient(srv.app)
    hdr = {"Authorization": f"Bearer {srv.OSINT_LAB_TOKEN}"}
    cid = "triage_unit_case"

    # 1. Seed graph entities
    r = client.post(
        "/graph/record",
        headers=hdr,
        json={
            "case_id": cid,
            "entities": [
                {"entity_type": "Person", "value": "Jordan Vance", "source": "seed"},
                {"entity_type": "Handle", "value": "@jvance-sec", "source": "osint_dork_search"},
                {"entity_type": "Person", "value": "Wrong Person Collision", "source": "osint_dork_search"},
            ],
            "edges": [
                {
                    "src_type": "Person",
                    "src_value": "Jordan Vance",
                    "dst_type": "Handle",
                    "dst_value": "@jvance-sec",
                    "relation": "handle",
                    "source": "osint_dork_search",
                }
            ],
        },
    )
    assert r.status_code == 200

    # 2. List cases & inspect detail
    cases_r = client.get("/cases", headers=hdr)
    assert cases_r.status_code == 200
    assert any(c["case_id"] == cid for c in cases_r.json()["cases"])

    detail = client.get(f"/case/{cid}", headers=hdr).json()
    ents = {e["value"]: e["id"] for e in detail["entities"]}

    # 3. Triage: confirm real handle, reject collision, inject manual confirmed email
    tr = client.post(
        f"/case/{cid}/triage",
        headers=hdr,
        json={
            "updates": [
                {"entity_id": ents["@jvance-sec"], "status": "confirmed", "analyst_notes": "Matches GitHub bio"},
                {"entity_id": ents["Wrong Person Collision"], "status": "rejected", "analyst_notes": "Different individual"},
            ],
            "add_entities": [
                {
                    "entity_type": "Email",
                    "value": "jordan@acmecyberholdings.example",
                    "status": "confirmed",
                    "notes": "Known work email",
                },
                {
                    "entity_type": "Profile",
                    "value": "GitHub: https://github.com/jvance-sec",
                    "status": "confirmed",
                    "notes": "Confirmed bio match",
                },
                {
                    "entity_type": "Profile",
                    "value": "TikTok: https://tiktok.com/@jvance-sec",
                    "status": "rejected",
                    "notes": "Unrelated username collision",
                },
            ],
        },
    )
    assert tr.status_code == 200
    tcase = tr.json()["case"]
    ents2 = {e["value"]: e["id"] for e in tcase["entities"]}

    # 3b. Link two confirmed entities with same_person_as
    tr_link = client.post(
        f"/case/{cid}/triage",
        headers=hdr,
        json={
            "add_edges": [
                {
                    "src_entity_id": ents2["@jvance-sec"],
                    "dst_entity_id": ents2["GitHub: https://github.com/jvance-sec"],
                    "relation": "same_person_as",
                }
            ]
        },
    )
    assert tr_link.status_code == 200
    tcase = tr_link.json()["case"]
    assert tcase["counts"]["confirmed"] == 3
    assert tcase["counts"]["rejected"] == 2
    assert "Wrong Person Collision" not in tcase["mermaid"]
    assert "TikTok:" not in tcase["mermaid"]
    assert "jordan@acmecyberholdings.example" in tcase["mermaid"]
    assert "same_person_as" in tcase["mermaid"]
    assert "Analyst-Verified Attribution & Triaged Findings" in tcase["dossier_markdown"]
    assert "same_person_as" in tcase["dossier_markdown"]
    assert "class " in tcase["mermaid"]

    # 4. Verify /ui serves XSS-safe HTML
    ui_r = client.get("/ui")
    assert ui_r.status_code == 200
    assert "osint-lab" in ui_r.text
    assert "innerHTML" not in ui_r.text
    assert "document.write(" not in ui_r.text


def test_phone_parsing_and_validation(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    import app.server as srv

    monkeypatch.setattr(srv, "CACHE_DB_PATH", tmp_path / "phone_test.db")
    monkeypatch.setattr(srv, "EVIDENCE_ROOT", tmp_path / "evidence")
    srv._init_db()

    async def _fake_searxng(client, query, max_results=8):
        return [
            {
                "title": "Contact — Acme Cyber Holdings LLC",
                "url": "https://acmecyberholdings.example/contact",
                "snippet": "Call Acme Cyber Holdings LLC at (760) 555-0199.",
            }
        ]

    monkeypatch.setattr(srv, "_query_searxng", _fake_searxng)

    client = TestClient(srv.app)
    hdr = {"Authorization": f"Bearer {srv.OSINT_LAB_TOKEN}"}

    r_ok = client.post("/person/phone", headers=hdr, json={"phone": "(760) 555-0199"})
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["ok"] is True
    assert body["e164"] == "+17605550199"
    assert "Acme Cyber Holdings LLC" in body["associated_companies"]

    r_bad = client.post("/person/phone", headers=hdr, json={"phone": "not-a-phone"})
    assert r_bad.status_code == 400


def test_virtual_office_detection_and_ip_ssrf_guard():
    from fastapi.testclient import TestClient

    import app.server as srv

    assert srv._detect_virtual_office("123 Main St, The UPS Store PMB 402")
    assert srv._detect_virtual_office("Regus Executive Suites, Suite 500")
    assert srv._detect_virtual_office("742 Evergreen Terrace, Springfield") == []

    client = TestClient(srv.app)
    hdr = {"Authorization": f"Bearer {srv.OSINT_LAB_TOKEN}"}

    for private_ip in ("127.0.0.1", "192.168.1.1", "10.0.0.5", "169.254.169.254", "::1"):
        r = client.post("/infra/ip", headers=hdr, json={"ip": private_ip})
        assert r.status_code == 400

    for et in ("Phone", "Address", "IP", "ASN", "Profile"):
        assert et in srv.VALID_ENTITY_TYPES
        assert et in srv.ALLOWED_ENTITY_TYPES

    # Verify InvestigateRequest coerces list/int fields sent by LLMs without 422
    inv = srv.InvestigateRequest(
        name="Jordan Vance",
        username=["jvance", "jvance-sec"],
        email=["jordan@acmecyberholdings.example"],
        license_id=1987654,
    )
    assert inv.username == "jvance, jvance-sec"
    assert inv.email == "jordan@acmecyberholdings.example"
    assert inv.license_id == "1987654"


def test_profile_pivot_extraction_and_medium_regex():
    from app.investigator import RE_SOCIAL_HANDLE, _extract_pivots_from_profile
    from app.server import RE_DOMAIN, RE_EMAIL, RE_HANDLE

    # Medium @handle regex extracts cleanly
    matched = [m.group(1) for pat in RE_SOCIAL_HANDLE for m in [pat.search("https://medium.com/@Wortz/some-article-123")] if m]
    assert "Wortz" in matched

    # Profile metadata extracts blog domain + cross-alias link + bio email with exact provenance
    pivs = _extract_pivots_from_profile(
        profile_label="GitHub: https://github.com/SixFiveMil",
        profile_data={
            "name": "hlldvr",
            "blog": "https://codeandcypher.example",
            "bio": "Contact jordan@codeandcypher.example",
            "twitter_username": "jvance_sec",
        },
        seen_handles={"sixfivemil"},
        seen_domains=set(),
        seen_emails=set(),
        re_handle=RE_HANDLE,
        re_domain=RE_DOMAIN,
        re_email=RE_EMAIL,
    )
    rels = {(p[2], p[3], p[4]) for p in pivs}
    assert ("profile_blog", "Domain", "codeandcypher.example") in rels
    assert ("profile_alias", "Handle", "hlldvr") in rels
    assert ("profile_twitter", "Handle", "jvance_sec") in rels
    assert ("profile_email", "Email", "jordan@codeandcypher.example") in rels
