"""Centralized registry of connector endpoints, PR feeds, noise filters, and official company domains."""

from __future__ import annotations

import os
import re
from typing import Any
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# 1. Airshow newsrooms & crawl rules
# ---------------------------------------------------------------------------
AIRSHOW_NEWS_URLS: dict[str, str] = {
    "Farnborough": "https://www.farnboroughairshow.com/resources/news-blogs/",
    "Paris Air Show": "https://www.siae.fr/media/",
    "Dubai Airshow": "https://www.dubaiairshow.aero/usefulinfo/info/news/",
    "Singapore Airshow": "https://www.singaporeairshow.com/media/singapore-airshow-newsroom",
    "ILA Berlin": "https://ila-berlin.com/en/press",
}

AIRSHOW_IRRELEVANT_PATHS: tuple[str, ...] = (
    "/visit/", "/attractions/", "/beauty-n-wellness/", "/shopping/",
    "/accommodation/", "/dining/", "/restaurants/", "/ticketing/", "/hospitality-packages/",
)

AIRSHOW_ROUNDUP_KEYWORDS: list[str] = [
    "deals", "orders", "day one", "day two", "day three", "day 1", "day 2", "day 3",
    "highlights", "wraps up", "fleet", "announces", "milestone", "commercial",
    "proves the future", "partnership", "expansion", "sustainability", "future",
]

IRRELEVANT_TEXT_REGEX = re.compile(
    r"\b(?:careers?|apprentices?|apprenticeships?|graduates?|intern|interns|internships?|"
    r"genz|traffic-arrangements?|transportation-advisory|public-days?|wedding|brewerkz|dorscon|coronavirus)\b|"
    r"(?:was appointed|prior to this,\s+\w+\s+held|in this role\s+(?:she|he)\s+manages)",
    re.IGNORECASE,
)

IRRELEVANT_URL_REGEX = re.compile(
    r"/(?:speakers?|aeroforum|archive|contact-us|faqs?|gallery|book-a-booth|201\d|2020|2021)(?:/|-|$)|"
    r"announces-.*-wave-of-speakers|world-space-week|space-achievements",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# 2. Regulatory index pages & regional presets
# ---------------------------------------------------------------------------
EASA_PRIMARY_INDEX_PAGES: tuple[str, ...] = (
    "https://ad.easa.europa.eu/",
    "https://www.easa.europa.eu/en/domains/aircraft-products/airworthiness-directives-ad/safety-publications-tool-interim-solution",
    "https://www.easa.europa.eu/en/domains/aircraft-products/airworthiness-directives-ad/archive-airworthiness-directives",
)

AEROSPACE_REGIONS: dict[str, dict[str, str]] = {
    "North America (US / Canada)": {"gl": "US", "ceid": "US:en", "hl": "en-US"},
    "Europe (EU / UK / France / Germany)": {"gl": "GB", "ceid": "GB:en", "hl": "en-GB"},
    "Asia-Pacific (Singapore / China / Japan / India)": {"gl": "SG", "ceid": "SG:en", "hl": "en-SG"},
    "Middle East (UAE / Qatar / Saudi Arabia)": {"gl": "AE", "ceid": "AE:en", "hl": "en"},
}

COUNTRY_KEYWORDS: dict[str, list[str]] = {
    "North America (US / Canada)": [
        "united states", "u.s.", "faa", "american", "united airlines", "delta", "jetblue", "canada", "air canada",
    ],
    "Europe (EU / UK / France / Germany)": [
        "europe", "easa", "france", "toulouse", "germany", "hamburg", "uk", "britain", "farnborough", "aegean", "wizz",
        "iberia",
    ],
    "Asia-Pacific (Singapore / China / Japan / India)": [
        "china", "comac", "singapore", "india", "indigo", "qantas", "australia", "japan", "korea", "starlux",
    ],
    "Middle East (UAE / Qatar / Saudi Arabia)": [
        "dubai", "uae", "emirates", "etihad", "flydubai", "abu dhabi", "qatar", "doha", "saudi", "riyadh",
    ],
}

# ---------------------------------------------------------------------------
# 3. Official manufacturer PR feeds & official OEM/Tier-1 domains
# ---------------------------------------------------------------------------
MANUFACTURER_PR_FEEDS: dict[str, dict[str, Any]] = {
    "Airbus": {
        "source_id": "SRC_005",
        "rss_url": "https://www.airbus.com/en/generate-rss-feeds?type=all-press-releases",
        "env_var": "",
        "match_pattern": r"\bairbus\b",
        "domains": ("airbus.com",),
        "is_airframe_oem": True,
        "engine_oem_cues": (),
    },
    "Boeing": {
        "source_id": "SRC_030",
        "rss_url": "https://boeing.mediaroom.com/news-releases-statements?pagetemplate=rss",
        "env_var": "",
        "match_pattern": r"\bboeing\b",
        "domains": ("boeing.com", "boeing.mediaroom.com"),
        "is_airframe_oem": True,
        "engine_oem_cues": (),
    },
    "RTX / Pratt & Whitney": {
        "source_id": "SRC_011",
        "rss_url": "",
        "env_var": "EWS_RTX_RSS_URL",
        "match_pattern": r"\b(?:pratt\s*(?:&|and)?\s*whitney|rtx|pw1100g|pw1500g|gtf|international\s+aero\s+engines)\b",
        "domains": ("rtx.com", "prattwhitney.com"),
        "is_airframe_oem": False,
        "engine_oem_cues": ("pratt", "international aero engines"),
    },
    "GE Aerospace": {
        "source_id": "SRC_010",
        "rss_url": "",
        "env_var": "EWS_GE_RSS_URL",
        "match_pattern": r"\b(?:ge\s+aerospace|general\s+electric|cfm|leap-?1[abc]|genx|ge9x)\b",
        "domains": ("geaerospace.com", "cfmaeroengines.com"),
        "is_airframe_oem": False,
        "engine_oem_cues": ("ge aerospace", "cfm"),
    },
}

PRIMARY_OEM_AND_TIER1_DOMAINS: frozenset[str] = frozenset({
    "airbus.com", "boeing.com", "boeing.mediaroom.com", "comac.cc",
    "embraer.com", "atr-aircraft.com", "dehavilland.com", "bombardier.com",
    "gulfstream.com", "gulfstreamnews.com", "txtav.com", "textron.com",
    "dassault-aviation.com", "pilatus-aircraft.com",
    "lockheedmartin.com", "northropgrumman.com", "leonardo.com", "baesystems.com",
    "geaerospace.com", "rtx.com", "prattwhitney.com", "rolls-royce.com",
    "safran-group.com", "cfmaeroengines.com", "honeywell.com",
    "spiritaero.com", "mtu.de", "liebherr.com", "howmet.com", "hexcel.com",
})


def get_active_pr_feeds(supplier_registry: list[dict[str, Any]] | None = None) -> dict[str, dict[str, Any]]:
    """Merge configured PR feeds with any optional `pressroom_rss` entries in AEROSPACE_SUPPLIER_REGISTRY."""
    active: dict[str, dict[str, Any]] = {}
    for brand, cfg in MANUFACTURER_PR_FEEDS.items():
        rss_url = (os.getenv(cfg["env_var"], "").strip() if cfg.get("env_var") else "") or str(
            cfg.get("rss_url") or "").strip()
        if rss_url:
            active[brand] = {**cfg, "rss_url": rss_url}

    for row in supplier_registry or ():
        rss_url = str(row.get("pressroom_rss") or "").strip()
        official = str(row.get("official_name") or "").strip()
        if not rss_url or not official or official in active:
            continue
        aliases = [a.strip() for a in (official, *(row.get("aliases") or ())) if
                   isinstance(a, str) and len(a.strip()) >= 3]
        host = (urlparse(rss_url).hostname or "").lower().removeprefix("www.")
        root = ".".join(host.split(".")[-2:]) if "." in host else host
        domains = tuple(dict.fromkeys([*(row.get("official_domains") or ()), *(d for d in (host, root) if d)]))
        active[official] = {
            "source_id": str(row.get("pressroom_source_id") or "SRC_005"),
            "rss_url": rss_url,
            "env_var": "",
            "match_pattern": r"(?<!\w)(?:" + "|".join(re.escape(a) for a in aliases) + r")(?!\w)",
            "domains": domains,
            "is_airframe_oem": row.get("default_tier") == "OEM (Final Assembler)",
            "engine_oem_cues": (),
        }
    return active


def get_primary_company_domains(supplier_registry: list[dict[str, Any]] | None = None) -> set[str]:
    """Combine base official OEM/Tier-1 domains with any `official_domains` declared in supplier registry."""
    domains = set(PRIMARY_OEM_AND_TIER1_DOMAINS)
    for cfg in MANUFACTURER_PR_FEEDS.values():
        domains.update(d.lower().removeprefix("www.") for d in cfg.get("domains") or () if d)
    for row in supplier_registry or ():
        for dom in row.get("official_domains") or ():
            if isinstance(dom, str) and dom.strip():
                domains.add(dom.strip().lower().removeprefix("www."))
    return domains


# ---------------------------------------------------------------------------
# 4. NewsAPI, Bluesky, YouTube, PR & NTSB noise/topic configs
# ---------------------------------------------------------------------------
NEWS_STATUS_TOPICS: dict[str, str] = {
    "certif": "certified OR granted OR approved OR completed",
    "deliver": "resumed OR restored OR backlog OR completed",
    "produc": "resumed OR restarted OR restored OR halted",
    "strike": "ended OR settled OR resumed OR agreement",
    "shortag": "restored OR recovered OR resolved OR resumed",
    "supply": "restored OR recovered OR resolved OR resumed",
    "defect": "fixed OR resolved OR repaired OR cleared",
    "ground": "lifted OR resumed OR restored",
    "delay": "resumed OR restored OR completed OR cancelled",
    "order": "cancelled OR reinstated OR confirmed",
    "engine": "engine OR engines OR turbine OR PW1100G OR GTF OR LEAP",
    "turbine": "turbine OR HPT OR disk OR blade OR inspection",
    "inspect": "inspection OR airworthiness OR directive OR maintenance",
    "directiv": "directive OR airworthiness OR FAA OR EASA",
    "problem": "problems OR issues OR defect OR grounded OR inspection",
    "issue": "issues OR problems OR defect OR grounded OR inspection",
    "powder": "powder OR metal OR GTF OR PW1100G OR inspection",
}

NEWS_NOISE_DOMAINS: frozenset[str] = frozenset({
    "onemileatatime.com", "thealviator.com", "dansdeals.com", "wimp.com",
    "motorbiscuit.com", "gizmodo.com",
})

SMART_CONTEXT_CORE_KEYWORDS: tuple[str, ...] = (
    "supplier", "safety", "delay", "defect", "easa", "faa",
    "titanium", "engine", "shortage", "directive", "inspection", "certification",
)

PR_NOISE_TOKENS: tuple[str, ...] = (
    "#shorts", "compilation", "takeoff", "landing", "cabin", "trip report", "flight simulator", "msfs",
)

BLUESKY_BOT_KEYWORDS: tuple[str, ...] = (
    "acarsdrama", "tlsflights", "adsbexchange", "adsb.fi", "air to ground message:",
    "boeingtracker", "airbustracker", "zenithboard", "#adsb", "ferried ",
)

YOUTUBE_NOISE_TOKENS: tuple[str, ...] = (
    "#shorts", "compilation", "1:200", "1:400", "scale model", "msfs", "flight simulator", "trip report",
)

NTSB_STOPWORDS: frozenset[str] = frozenset({
    "latest", "ntsb", "aviation", "accident", "incident", "aircraft",
    "investigation", "findings", "faa", "easa", "airworthiness", "directive",
    "directives", "federal", "register", "proposed", "safety", "status", "report",
})

NTSB_GENERIC_TOKENS: frozenset[str] = frozenset({
    "boeing", "airbus", "embraer", "comac", "737", "a320", "a350", "787", "777", "max", "neo", "airlines",
})

# ---------------------------------------------------------------------------
# 5. Platform groups, allowed platform labels & SOURCE_REGISTRY channel mapping
# ---------------------------------------------------------------------------
PLATFORM_GROUPS: dict[str, list[str]] = {
    "news api & market intelligence": ["news"],
    "faa / easa / ntsb – regulatory & safety": ["regulatory", "ntsb"],
    "faa / easa / ntsb - regulatory & safety": ["regulatory", "ntsb"],
    "oem & supplier pressroom": ["pr"],
    "airshow & industry contracts": ["airshow"],
    "bluesky & youtube": ["bluesky", "youtube"],
}

ALLOWED_PLATFORMS: frozenset[str] = frozenset({
    "news", "news api", "regulatory", "faa", "easa", "faa & easa regulations",
    "ntsb", "ntsb investigations", "pr", "official pr releases", "bluesky",
    "bluesky social network", "youtube", "youtube videos", "airshow", "airshow websites",
    "exa", "exa semantic search",
})

UNVERIFIED_SOCIAL_VIDEO_DOMAINS: frozenset[str] = frozenset({
    "bsky.app", "youtube.com", "youtu.be", "reddit.com", "tiktok.com", "x.com", "twitter.com",
})

_BASE_PLATFORM_SIDS: dict[str, set[str]] = {
    "bluesky": {"SRC_007"},
    "youtube": {"SRC_008"},
    "news": {"SRC_004"},
    "airshow": {"SRC_006"},
    "regulatory": {"SRC_001", "SRC_002"},
    "ntsb": {"SRC_003"},
    "pr": {"SRC_005", "SRC_027", "SRC_030", "SRC_031"},
}


def get_platform_source_ids(source_registry: dict[str, dict[str, Any]] | None = None) -> dict[str, set[str]]:
    """Derive platform -> SRC_xxx sets dynamically from SOURCE_REGISTRY while keeping base defaults."""
    mapping = {k: set(v) for k, v in _BASE_PLATFORM_SIDS.items()}
    for sid, cfg in (source_registry or {}).items():
        if not isinstance(cfg, dict):
            continue
        cat = str(cfg.get("category") or "").strip().lower()
        name = str(cfg.get("name") or "").strip().lower()
        if sid == "SRC_003" or "ntsb" in name:
            mapping["ntsb"].add(sid)
        elif cat in mapping:
            mapping[cat].add(sid)
    return mapping


def get_airshow_domains() -> set[str]:
    """Extract normalized hostnames of all registered airshow newsrooms."""
    return {
        (urlparse(url).hostname or "").lower().removeprefix("www.")
        for url in AIRSHOW_NEWS_URLS.values()
        if urlparse(url).hostname
    }
