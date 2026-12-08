#!/usr/bin/env python3
"""osint-lab — 2-Wave Deterministic OSINT Pivoting & Dossier Engine.

Runs Wave 1 passive collection in parallel, extracts high-confidence pivots
(handles, domains, emails, CA DRE licenses, LLCs/brokerages) from verified
tool outputs, runs bounded Wave 2 enrichment on newly discovered entities,
persists everything into the SQLite entity-pivot graph, and renders a
100% factual, zero-hallucination Markdown dossier.
"""

from __future__ import annotations

import asyncio
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

# Generic platforms that should NOT be pivoted as "target company domains"
GENERIC_DOMAINS = frozenset(
    {
        "google.com", "youtube.com", "youtu.be", "facebook.com", "instagram.com",
        "linkedin.com", "twitter.com", "x.com", "tiktok.com", "threads.net",
        "threads.com", "reddit.com", "yelp.com", "zillow.com", "realtor.com",
        "redfin.com", "trulia.com", "homes.com", "wikipedia.org", "github.com",
        "gitlab.com", "medium.com", "amazon.com", "issuu.com", "trustpilot.com",
        "bbb.org", "courtlistener.com", "sec.gov", "dre.ca.gov", "www2.dre.ca.gov",
        "archive.org", "web.archive.org", "gravatar.com", "t.me", "calendly.com",
        "goodreads.com", "disqus.com", "tumblr.com", "myspace.com", "pinterest.com",
        "vimeo.com", "soundcloud.com", "spotify.com", "apple.com", "microsoft.com",
        "cloudflare.com", "godaddy.com", "duckduckgo.com", "bing.com", "yahoo.com",
        "nytimes.com", "washingtonpost.com", "forbes.com", "bloomberg.com",
        "crunchbase.com", "opencorporates.com", "dnb.com", "zoominfo.com",
        "rocketreach.co", "whitepages.com", "spokeo.com", "beenverified.com",
        "fastpeoplesearch.com", "truepeoplesearch.com", "peoplefinders.com",
        "mylife.com", "radaris.com", "intelius.com", "coldwellbanker.com",
        "compass.com", "kw.com", "remax.com", "century21.com", "prevu.com",
    }
)

RE_SOCIAL_HANDLE = [
    re.compile(r"https?://(?:www\.)?instagram\.com/([A-Za-z0-9._]{2,30})/?(?:\?|$)", re.I),
    re.compile(r"https?://(?:www\.)?linkedin\.com/in/([A-Za-z0-9_-]{3,40})/?(?:\?|$)", re.I),
    re.compile(r"https?://(?:www\.)?github\.com/([A-Za-z0-9-]{2,39})/?(?:\?|$)", re.I),
    re.compile(r"https?://(?:www\.)?(?:twitter|x)\.com/([A-Za-z0-9_]{2,30})/?(?:\?|$)", re.I),
    re.compile(r"https?://(?:www\.)?tiktok\.com/@([A-Za-z0-9._]{2,30})/?(?:\?|$)", re.I),
    re.compile(r"https?://(?:www\.)?youtube\.com/@([A-Za-z0-9._-]{2,40})/?(?:\?|$)", re.I),
    re.compile(r"https?://(?:www\.)?medium\.com/@([A-Za-z0-9._-]{2,40})(?:/|\?|$)", re.I),
    re.compile(r"https?://(?:www\.)?bsky\.app/profile/([A-Za-z0-9.-]{3,60})/?(?:\?|$)", re.I),
]
LOGIN_WALLED_PROFILE_HOSTS = frozenset(
    {
        "facebook.com", "instagram.com", "linkedin.com", "twitter.com", "x.com",
        "tiktok.com", "threads.com", "threads.net", "snapchat.com", "discord.com",
        "twitchtracker.com", "bit.ly",
    }
)
RE_URL_IN_TEXT = re.compile(r"https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,15}(?:/[^\s\"'<>)\]]*)?", re.I)
BAD_HANDLES = frozenset(
    {
        "p", "reel", "reels", "explore", "stories", "watch", "channel", "c", "user", "users",
        "posts", "share", "intent", "search", "about", "team", "home", "login", "signup",
        "company", "in", "pub", "orgs", "topics", "features", "pricing",
        "profile", "profiles", "index", "default", "error", "unknown", "untitled", "account", "member",
    }
)
RE_DRE_NUM = re.compile(r"\b(?:CA\s*)?(?:DRE|BRE)\s*#?:?\s*(0\d{7})\b", re.I)
RE_EMAIL_TEXT = re.compile(r"\b([A-Za-z0-9][A-Za-z0-9._%+-]{1,40}@[A-Za-z0-9.-]+\.[A-Za-z]{2,15})\b")
RE_ENTITY_CORP = re.compile(r"\b([A-Z][A-Za-z0-9&'.-]{1,28}(?:\s+[A-Z][A-Za-z0-9&'.-]{1,28}){0,3},?\s+(?:LLC|Inc\.?|Corp\.?|LLP|LP))\b")


def _base_domain(host: str) -> str:
    h = host.lower().strip().lstrip("www.")
    parts = h.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else h


def _slugify(text: str, max_len: int = 48) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_")
    return s[:max_len] or "osint_case"


def _extract_pivots(
    seed_name: str,
    seed_company: str,
    seed_domains: set[str],
    seed_emails: set[str],
    seed_handles: set[str],
    seed_dres: set[str],
    web_hits: list[dict[str, Any]],
    email_results: list[dict[str, Any]],
    domain_results: list[dict[str, Any]],
    dre_results: list[dict[str, Any]],
    re_handle: re.Pattern[str],
    re_domain: re.Pattern[str],
    re_email: re.Pattern[str],
) -> dict[str, list[tuple[str, str]]]:
    """Extract high-confidence Wave 2 pivots with provenance (value, reason)."""
    pivots: dict[str, list[tuple[str, str]]] = {
        "handles": [],
        "domains": [],
        "emails": [],
        "ca_dre": [],
        "companies": [],
    }
    seen_h = {h.lower() for h in seed_handles}
    seen_d = {d.lower() for d in seed_domains}
    seen_e = {e.lower() for e in seed_emails}
    seen_dre = set(seed_dres)
    def _norm_corp(s: str) -> str:
        return re.sub(r"[\s.,]+", " ", s).strip().lower()

    seen_c = {_norm_corp(c) for c in (seed_name, seed_company) if c}

    brand_tokens = {
        w.lower()
        for w in re.findall(r"[A-Za-z0-9]{4,}", f"{seed_name} {seed_company}")
        if w.lower() not in {"homes", "realty", "group", "team", "corp", "company", "services", "solutions", "holdings"}
    }

    # 1. From SearXNG web hits
    for hit in web_hits:
        url = str(hit.get("url", ""))
        title = str(hit.get("title", ""))
        snippet = str(hit.get("snippet", ""))
        blob = f"{title} {snippet}"

        # Social handles from URLs (require target name/brand/handle token in URL or title to avoid unrelated search hits)
        rel_ctx = f"{url} {title}".lower()
        rel_tokens = brand_tokens | {h.lower() for h in seed_handles if len(h) >= 3}
        for pat in RE_SOCIAL_HANDLE:
            m = pat.search(url)
            if m:
                h = m.group(1).strip()
                if (
                    h.lower() not in BAD_HANDLES
                    and h.lower() not in seen_h
                    and re_handle.match(h)
                    and (not rel_tokens or any(tok in rel_ctx for tok in rel_tokens))
                ):
                    seen_h.add(h.lower())
                    pivots["handles"].append((h, f"Social URL: {url[:80]}"))

        # Candidate target domains (only if URL host shares a brand token with target)
        try:
            host = (urlparse(url).hostname or "").lower().lstrip("www.")
            base = _base_domain(host)
            if (
                base
                and base not in GENERIC_DOMAINS
                and base not in seen_d
                and re_domain.match(base)
                and any(tok in base for tok in brand_tokens)
            ):
                seen_d.add(base)
                pivots["domains"].append((base, f"Brand-matched URL: {url[:80]}"))
        except Exception:
            pass

        # CA DRE numbers
        for m in RE_DRE_NUM.finditer(blob):
            lic = m.group(1)
            if lic not in seen_dre:
                seen_dre.add(lic)
                pivots["ca_dre"].append((lic, f"DRE mention in {url[:60]}"))

        # Public emails
        for m in RE_EMAIL_TEXT.finditer(blob):
            em = m.group(1).lower()
            if em not in seen_e and not em.endswith((".png", ".jpg")) and "example.com" not in em and re_email.match(em):
                seen_e.add(em)
                pivots["emails"].append((em, f"Public mention in {url[:60]}"))

        # Associated LLC / Inc / Corp entities (scan title & snippet separately so titles don't glue onto snippets)
        for text_chunk in (title, snippet):
            for m in RE_ENTITY_CORP.finditer(text_chunk):
                corp = m.group(1).strip().rstrip(".,")
                norm = _norm_corp(corp)
                if norm not in seen_c and len(corp) >= 5 and "zillow" not in norm:
                    seen_c.add(norm)
                    pivots["companies"].append((corp, f"Entity mention in {url[:60]}"))

    # 2. From email footprint results (Gravatar + GitHub)
    for er in email_results:
        grav = er.get("gravatar") or {}
        if grav.get("found") and grav.get("preferredUsername"):
            h = str(grav["preferredUsername"]).strip()
            if h.lower() not in seen_h and re_handle.match(h):
                seen_h.add(h.lower())
                pivots["handles"].append((h, f"Gravatar for {er.get('email')}"))
        gh = er.get("github") or {}
        for u in gh.get("users") or []:
            h = str(u.get("login", "")).strip()
            if h and h.lower() not in seen_h and re_handle.match(h):
                seen_h.add(h.lower())
                pivots["handles"].append((h, f"GitHub email match for {er.get('email')}"))

    # 3. From CA DRE results (responsible broker license)
    for dr in dre_results:
        excerpt = str(dr.get("raw_excerpt", ""))
        for m in re.finditer(r"License ID:\s*(0\d{7})", excerpt):
            lic = m.group(1)
            if lic not in seen_dre:
                seen_dre.add(lic)
                pivots["ca_dre"].append((lic, f"Broker on CA DRE #{dr.get('license_id')}"))

    # Cap Wave 2 breadth for speed & focus
    return {
        "handles": pivots["handles"][:2],
        "domains": pivots["domains"][:2],
        "emails": pivots["emails"][:2],
        "ca_dre": pivots["ca_dre"][:2],
        "companies": pivots["companies"][:2],
    }


def _extract_pivots_from_profile(
    *,
    profile_label: str,
    profile_data: dict[str, Any],
    seen_handles: set[str],
    seen_domains: set[str],
    seen_emails: set[str],
    re_handle: re.Pattern[str],
    re_domain: re.Pattern[str],
    re_email: re.Pattern[str],
) -> list[tuple[str, str, str, str, str, str]]:
    """Extract provenanced pivots from an enriched public social profile.

    Returns list of (parent_type, parent_val, relation, child_type, child_val, reason).
    """
    out: list[tuple[str, str, str, str, str, str]] = []
    bio = str(profile_data.get("bio") or "")
    blog = str(profile_data.get("blog") or "").strip()
    display_name = str(profile_data.get("name") or "").strip()
    tw = str(profile_data.get("twitter_username") or "").strip().lstrip("@")
    email = str(profile_data.get("email") or "").strip().lower()
    links = [str(u).strip() for u in (profile_data.get("links") or []) if u]

    # 1. Explicit blog / website URL -> Domain pivot
    candidate_urls = ([blog] if blog else []) + links + RE_URL_IN_TEXT.findall(bio)
    for raw_u in candidate_urls:
        u = raw_u if "://" in raw_u else f"https://{raw_u}"
        try:
            host = (urlparse(u).hostname or "").lower().lstrip("www.")
            base = _base_domain(host)
            if base and base not in GENERIC_DOMAINS and base not in seen_domains and re_domain.match(base):
                seen_domains.add(base)
                rel = "profile_blog" if raw_u == blog else "profile_link"
                out.append(("Profile", profile_label, rel, "Domain", base, f"Extracted from {profile_label}"))
        except Exception:
            pass
        # Also check if an outbound link is another social profile handle
        for pat in RE_SOCIAL_HANDLE:
            m = pat.search(u)
            if m:
                h = m.group(1).strip().split(".")[0] if "bsky.app" in u.lower() else m.group(1).strip()
                if h and h.lower() not in BAD_HANDLES and h.lower() not in seen_handles and re_handle.match(h):
                    seen_handles.add(h.lower())
                    out.append(("Profile", profile_label, "profile_social_link", "Handle", h, f"Outbound link on {profile_label}"))

    # 2. Twitter username or single-token handle-like display name (e.g. GitHub name="hlldvr")
    if tw and tw.lower() not in BAD_HANDLES and tw.lower() not in seen_handles and re_handle.match(tw):
        seen_handles.add(tw.lower())
        out.append(("Profile", profile_label, "profile_twitter", "Handle", tw, f"Twitter link on {profile_label}"))

    if display_name and " " not in display_name and re_handle.match(display_name) and display_name.lower() not in BAD_HANDLES:
        # Always emit the provenance link even if already seen (ties two aliases together in Mermaid!)
        out.append(("Profile", profile_label, "profile_alias", "Handle", display_name, f"Display name alias on {profile_label}"))
        seen_handles.add(display_name.lower())

    # 3. Public email on profile or in bio
    for candidate_em in ([email] if email else []) + [m.group(1).lower() for m in RE_EMAIL_TEXT.finditer(bio)]:
        if candidate_em and candidate_em not in seen_emails and "example.com" not in candidate_em and re_email.match(candidate_em):
            seen_emails.add(candidate_em)
            out.append(("Profile", profile_label, "profile_email", "Email", candidate_em, f"Public email on {profile_label}"))

    return out


def _render_dossier_markdown(
    *,
    target_title: str,
    case_id: str,
    today: str,
    tools_run: list[str],
    pivot_log: list[str],
    web_hits: list[dict[str, Any]],
    corp_results: list[dict[str, Any]],
    dre_results: list[dict[str, Any]],
    handle_results: list[dict[str, Any]],
    email_results: list[dict[str, Any]],
    domain_results: list[dict[str, Any]],
    mermaid_graph: str,
    overlaps: list[dict[str, Any]],
    waves_run: int = 2,
    profile_enrichments: Optional[list[dict[str, Any]]] = None,
) -> str:
    dom_summary = ", ".join(f"`{d.get('domain')}`" for d in domain_results) or "None"
    hdl_summary = ", ".join(f"`{h.get('username')}` ({h.get('claimed_count', 0)} hits)" for h in handle_results) or "None"
    em_summary = ", ".join(f"`{e.get('email')}`" for e in email_results) or "None"
    corp_summary = ", ".join(f"`{c.get('entity_name')}`" for c in corp_results) or "None"
    dre_summary = ", ".join(f"`#{d.get('license_id')}` ({d.get('name') or 'not found'})" for d in dre_results) or "None"

    lines: list[str] = [
        "---",
        f'title: "OSINT Dossier — {target_title}"',
        f"date: {today}",
        f'case_id: "{case_id}"',
        "category: osint-investigation",
        "type: dossier",
        "status: active",
        "tags:",
        "  - osint",
        "  - passive-intel",
        "  - auto-pivot",
        f'summary: "2-wave passive public-data OSINT dossier for {target_title} generated deterministically by osint-lab."',
        "---",
        "",
        "> [!INFO] Case Scope & Guardrails",
        f"> **Target:** {target_title} | **Case ID:** `{case_id}`",
        f"> **Method:** 100% passive, free, publicly available data collected via `osint-lab` ({waves_run}-wave convergence pivot engine) on {today}.",
        f"> **Tools Run:** {', '.join(f'`{t}`' for t in dict.fromkeys(tools_run))}",
        "",
        "## 1. Executive Summary & Pivot Trail",
        f"- **Domains Analyzed:** {dom_summary}",
        f"- **Handles Checked (`Maigret`):** {hdl_summary}",
        f"- **Emails Checked:** {em_summary}",
        f"- **Corporate / Court Registries Checked:** {corp_summary}",
        f"- **CA DRE Licenses Checked:** {dre_summary}",
    ]
    if pivot_log:
        lines.append("")
        lines.append(f"### Multi-Wave Convergence Log ({waves_run} wave(s))")
        for pl in pivot_log:
            lines.append(f"- {pl}")
    if profile_enrichments:
        lines += [
            "",
            "### Enriched Public Social Profiles (Bio / Blog / Alias Extraction)",
            "| Profile | Display Name | Blog / Website | Bio Excerpt |",
            "| :--- | :--- | :--- | :--- |",
        ]
        for pe in profile_enrichments[:15]:
            plbl = str(pe.get("profile", "")).replace("|", "-")
            pname = str(pe.get("name") or "—").replace("|", "-")[:60]
            pblog = str(pe.get("blog") or "—").replace("|", "-")[:80]
            pbio = str(pe.get("bio") or "—").replace("|", "-").replace("\n", " ")[:120]
            lines.append(f"| {plbl} | {pname} | {pblog} | {pbio} |")

    # Section 2: Corporate, Court & Regulatory Records
    lines += [
        "",
        "## 2. Official Court, Regulatory & Corporate Records",
        "| Source | Target | Result / Summary | Reference |",
        "| :--- | :--- | :--- | :--- |",
    ]
    row_added = False
    for cr in corp_results:
        ename = cr.get("entity_name", "")
        cl = cr.get("courtlistener") or {}
        if cl.get("configured"):
            cnt = cl.get("count", 0)
            sample = "; ".join(f"{h.get('caseName')} ({h.get('dateFiled')})" for h in (cl.get("hits") or [])[:3])
            lines.append(f"| **CourtListener (Federal)** | {ename} | {cnt} docket(s) indexed{(': ' + sample) if sample else ''} | courtlistener.com |")
            row_added = True
        leis = cr.get("gleif_lei") or []
        if leis:
            top = "; ".join(f"{x.get('legal_name')} ({x.get('lei')}, {x.get('jurisdiction')})" for x in leis[:3])
            lines.append(f"| **GLEIF LEI** | {ename} | {top} | api.gleif.org |")
            row_added = True
        secs = cr.get("sec_edgar") or []
        if secs:
            top = "; ".join(f"{x.get('form')} ({x.get('file_date')})" for x in secs[:3])
            lines.append(f"| **SEC EDGAR** | {ename} | {len(secs)} filing hit(s): {top} | sec.gov |")
            row_added = True
    for dr in dre_results:
        status = dr.get("status") or ("Found" if dr.get("found") else "Not found")
        comment = dr.get("comment") or ""
        lines.append(
            f"| **CA DRE Official** | `#{dr.get('license_id')}` ({dr.get('name') or 'Unknown'}) | {dr.get('license_type', '')} — {status} (exp {dr.get('expiration_date', 'N/A')}) {comment} | {dr.get('source_url', '')} |"
        )
        row_added = True
    if not row_added:
        lines.append("| Public Registries | Target | No federal court, GLEIF, SEC, or CA DRE records matched | — |")

    # Section 3: Person Footprint
    lines += ["", "## 3. Person Footprint (Web, Handles & Email)"]
    if web_hits:
        lines += [
            "### Verified Public Web Mentions (`SearXNG`)",
            "| Title | URL | Snippet |",
            "| :--- | :--- | :--- |",
        ]
        seen_urls: set[str] = set()
        for h in web_hits:
            u = str(h.get("url", ""))
            if not u or u in seen_urls:
                continue
            seen_urls.add(u)
            t = str(h.get("title", "")).replace("|", "-")[:100]
            sn = str(h.get("snippet", "")).replace("|", "-").replace("\n", " ")[:180]
            lines.append(f"| {t} | {u} | {sn} |")
            if len(seen_urls) >= 12:
                break

    for hr in handle_results:
        lines += [
            "",
            f"### Handle Correlation (`Maigret` — `@{hr.get('username')}`, {hr.get('claimed_count', 0)} claimed / top {hr.get('top_sites_checked', 100)} sites)",
            "> [!WARNING] Handle matches below are **unverified username hits** until corroborated by bio/photo/domain overlap.",
            "| Platform | Profile URL | Tags |",
            "| :--- | :--- | :--- |",
        ]
        profs = hr.get("claimed_profiles") or []
        if profs:
            for p in profs[:20]:
                tags = ", ".join(p.get("tags") or [])
                lines.append(f"| {p.get('site')} | {p.get('url')} | {tags} |")
        else:
            lines.append("| None | No claimed profiles in top sites checked | — |")

    for er in email_results:
        grav = er.get("gravatar") or {}
        pgp = er.get("openpgp") or {}
        gh = er.get("github") or {}
        xon = er.get("xposedornot") or {}
        holehe = er.get("holehe_registered_sites") or []
        lines += [
            "",
            f"### Email Footprint (`{er.get('email')}`)",
            f"- **Gravatar:** {'Found — ' + str(grav.get('displayName') or grav.get('preferredUsername') or grav.get('profileUrl')) if grav.get('found') else 'Not found'}",
            f"- **OpenPGP Keyserver:** {'Public key found' if pgp.get('found') else 'Not found'}",
            f"- **GitHub Email Match:** {', '.join(u.get('url', '') for u in (gh.get('users') or [])) or 'None'}",
            f"- **XposedOrNot (Public Breach Metadata):** {len(xon.get('breaches') or [])} breach list(s) returned",
            f"- **Holehe Public Site Registrations:** {', '.join(holehe[:15]) or 'None detected'}",
        ]

    # Section 4: Infrastructure & Threat-Intel Matrix
    lines += ["", "## 4. Infrastructure & Threat-Intel Matrix"]
    if domain_results:
        for dr in domain_results:
            dom = dr.get("domain", "")
            rdap = dr.get("rdap") or {}
            ev = rdap.get("events") or {}
            dns_r = dr.get("dns") or {}
            vt = dr.get("virustotal") or {}
            otx = dr.get("otx") or {}
            idb = dr.get("shodan_internetdb") or []
            subs = dr.get("subdomains") or []
            wb = dr.get("wayback") or {}
            spf_recs = [t for t in (dns_r.get("TXT") or []) if "v=spf1" in t.lower()]
            spf_flag = " **(WARNING: Multiple SPF records -> RFC 7208 PermError!)**" if len(spf_recs) > 1 else ""
            dmarc_recs = dns_r.get("DMARC") or []
            dmarc_flag = " **(WARNING: Invalid DMARC record!)**" if (dmarc_recs and not any("v=dmarc1" in x.lower() for x in dmarc_recs)) else ""

            vt_stats = vt.get("last_analysis_stats") or {}
            vt_str = (
                f"malicious={vt_stats.get('malicious', 0)}, suspicious={vt_stats.get('suspicious', 0)}, harmless={vt_stats.get('harmless', 0)}, registrar={vt.get('registrar') or 'N/A'}"
                if vt.get("configured") and not vt.get("error")
                else "Not configured / unavailable"
            )
            otx_str = (
                f"pulses={otx.get('pulse_count', 0)}, passive_dns={len(otx.get('passive_dns_addresses') or [])} addr(s)"
                if otx.get("configured") and not otx.get("error")
                else "Not configured / unavailable"
            )
            idb_str = "; ".join(
                f"{x.get('ip')}: ports={x.get('ports', [])}, vulns={len(x.get('vulns') or [])}"
                for x in idb[:3]
                if isinstance(x, dict)
            ) or "None"

            lines += [
                f"### Domain: `{dom}`",
                f"- **RDAP Dates:** Registered `{ev.get('registration', 'N/A')}` | Expires `{ev.get('expiration', 'N/A')}` | NS: `{', '.join(rdap.get('nameservers') or []) or 'N/A'}`",
                f"- **A Records:** `{', '.join(dns_r.get('A') or []) or 'None'}` | **MX:** `{', '.join(dns_r.get('MX') or []) or 'None'}`",
                f"- **SPF:** `{'; '.join(spf_recs) or 'None'}`{spf_flag}",
                f"- **DMARC:** `{'; '.join(dmarc_recs) or 'None'}`{dmarc_flag}",
                f"- **VirusTotal:** {vt_str}",
                f"- **AlienVault OTX:** {otx_str}",
                f"- **Shodan InternetDB (Passive):** {idb_str}",
                f"- **Subdomains (`crt.sh`, {len(subs)} total):** `{', '.join(subs[:15]) or 'None'}`",
                f"- **Wayback Snapshots:** {wb.get('snapshot_sample_count', 0)} sample(s) (earliest `{wb.get('earliest', 'N/A')}`, latest `{wb.get('latest', 'N/A')}`)",
                "",
            ]
    else:
        lines.append("- No target domains provided or pivoted.")

    # Section 5: Entity Relationship Map
    lines += [
        "",
        "## 5. Entity Relationship & Cross-Case Pivot Graph",
        f"- **Cross-Case Overlaps (SQLite Graph):** {len(overlaps)} overlap(s)"
        + (": " + "; ".join(f"{o['entity_type']} `{o['value']}` also in {o['other_cases']}" for o in overlaps[:5]) if overlaps else ""),
        "```mermaid",
        mermaid_graph,
        "```",
        "",
        "## 6. Blind Spots & Verification Notes",
        "- **County-Level Superior Courts:** Local state civil/criminal/family dockets are not indexed by CourtListener or web search and require a direct county court portal check if needed.",
        "- **Evidence Preservation:** Run `osint_archive_url(url, case_id)` on any key webpage before making external contact to freeze a SHA-256 snapshot.",
    ]
    return "\n".join(lines).strip() + "\n"

