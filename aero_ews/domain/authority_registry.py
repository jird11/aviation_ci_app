"""Centralized registry of aviation and corporate regulatory authorities."""

AUTHORITY_REGISTRY = {
    "FAA": {
        "name_pattern": r"\bFederal\s+Aviation\s+Administration\b",
        "domains": frozenset({"faa.gov", "federalregister.gov", "govinfo.gov", "regulations.gov"}),
        "is_aviation_regulator": True,
    },
    "EASA": {
        "name_pattern": r"\bEuropean\s+Union\s+Aviation\s+Safety\s+Agency\b",
        "domains": frozenset({"easa.europa.eu"}),
        "is_aviation_regulator": True,
    },
    "NTSB": {
        "name_pattern": r"\bNational\s+Transportation\s+Safety\s+Board\b",
        "domains": frozenset({"ntsb.gov"}),
        "is_aviation_regulator": True,
    },
    "SEC": {
        "name_pattern": r"\bSecurities\s+and\s+Exchange\s+Commission\b",
        "domains": frozenset({"sec.gov"}),
        "is_aviation_regulator": False,
    },
    "CAA": {
        "name_pattern": r"\bCivil\s+Aviation\s+Authority\b",
        "domains": frozenset({"caa.co.uk"}),
        "is_aviation_regulator": True,
    },
    "TCCA": {
        "name_pattern": r"\bTransport\s+Canada\b",
        "domains": frozenset({"tc.canada.ca"}),
        "is_aviation_regulator": True,
    },
    "TSB": {
        "name_pattern": r"\bTransportation\s+Safety\s+Board\b",
        "domains": frozenset({"tsb.gc.ca"}),
        "is_aviation_regulator": True,
    },
    "CAAC": {
        "name_pattern": r"\bCivil\s+Aviation\s+Administration\s+of\s+China\b",
        "domains": frozenset({"caac.gov.cn"}),
        "is_aviation_regulator": True,
    },
    "ANAC": {
        "name_pattern": r"\bAg[eê]ncia\s+Nacional\s+de\s+Avia[cç][aã]o\s+Civil\b",
        "domains": frozenset({"anac.gov.br"}),
        "is_aviation_regulator": True,
    },
    "CASA": {
        "name_pattern": r"\bCivil\s+Aviation\s+Safety\s+Authority\b",
        "domains": frozenset({"casa.gov.au"}),
        "is_aviation_regulator": True,
    },
    "BEA": {
        "name_pattern": r"\bBureau\s+d['’]Enqu[eê]tes\s+et\s+d['’]Analyses\b",
        "domains": frozenset({"bea.aero"}),
        "is_aviation_regulator": True,
    },
    "ICAO": {
        "name_pattern": r"\bInternational\s+Civil\s+Aviation\s+Organization\b",
        "domains": frozenset({"icao.int"}),
        "is_aviation_regulator": True,
    },
    "EC": {
        "name_pattern": r"\bEuropean\s+Commission\b",
        "domains": frozenset({"ec.europa.eu", "eur-lex.europa.eu"}),
        "is_aviation_regulator": True,
    },
    "ECFR": {
        "name_pattern": r"\bCode\s+of\s+Federal\s+Regulations\b",
        "domains": frozenset({"ecfr.gov"}),
        "is_aviation_regulator": True,
    },
}

AUTHORITY_CODES = ("FAA", "EASA", "NTSB", "SEC", "CAA", "TCCA", "TSB", "CAAC", "ANAC", "CASA", "BEA")
AUTHORITY_NAMES = {code: cfg["name_pattern"] for code, cfg in AUTHORITY_REGISTRY.items()}
AUTHORITY_DOMAINS = {code: set(cfg["domains"]) for code, cfg in AUTHORITY_REGISTRY.items() if
                     code not in {"SEC", "ICAO", "ECFR"}}
REGULATOR_DOMAINS = frozenset().union(
    *(cfg["domains"] for cfg in AUTHORITY_REGISTRY.values() if cfg["is_aviation_regulator"]))
OFFICIAL_DOMAINS = REGULATOR_DOMAINS | frozenset({"sec.gov"})


def is_regulator_host(host: str) -> bool:
    """Return True if host matches or is a subdomain of any registered regulator domain."""
    h = str(host or "").lower().removeprefix("www.")
    return bool(h) and any(h == d or h.endswith(f".{d}") for d in REGULATOR_DOMAINS)


import re

FAA_DOCKET_RE = re.compile(r"(?<![A-Z0-9])FAA-20\d{2}-\d{3,7}(?!\d)", re.I)
FR_DOC_NUMBER_RE = re.compile(r"(?<![A-Z0-9-])20\d{2}-\d{4,6}(?!\d)", re.I)
EASA_AD_RE = re.compile(r"\b(?:EASA\s+P?AD\s+)?(20\d{2}-\d{4}(?:[RC]\d+)?)\b", re.I)
NTSB_CASE_RE = re.compile(r"\b[A-Z]{3}\d{2}[A-Z]{2}\d{3}\b", re.I)
ALL_REGULATORY_IDS_RE = re.compile(
    r"\bFAA-20\d{2}-\d{3,7}\b|\b20\d{2}-\d{5}\b|\b(?:EASA\s+P?AD\s+)?20\d{2}-\d{4}(?:[RC]\d+)?\b|\b[A-Z]{3}\d{2}[A-Z]{2}\d{3}\b",
    re.I,
)
