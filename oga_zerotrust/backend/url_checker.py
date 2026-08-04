"""
Oga_ZeroTrust URL threat checker.

Three layers, checked in order (fastest/free first):
1. Heuristics - instant, no API calls, catches common Nigerian-scam URL patterns
2. URLhaus (abuse.ch) - free, no signup required, catches known malware/phishing URLs
3. Google Safe Browsing - optional, only runs if GOOGLE_SAFE_BROWSING_KEY is set
   (best coverage, but requires a free Google Cloud API key to enable)

Any layer finding a threat short-circuits the rest - we don't need three
opinions once one source says "dangerous".
"""

import os
import re
import requests
from urllib.parse import urlparse

URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/url/"
SAFE_BROWSING_API = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

# Brand names commonly impersonated in Nigerian phishing - combined with
# suspicious keywords below, this catches typosquatting like "gtb-verify.net"
WATCHED_BRANDS = [
    'gtbank', 'gtb', 'accessbank', 'zenithbank', 'firstbank', 'uba', 'kuda',
    'opay', 'palmpay', 'moniepoint', 'mtn', 'airtel', 'glo', 'efcc', 'cbn',
    'nibss', 'paystack', 'flutterwave', 'paypal', 'whatsapp'
]
SUSPICIOUS_KEYWORDS = [
    'verify', 'secure', 'login', 'update', 'confirm', 'suspend', 'unlock',
    'validate', 'reactivate', 'limited', 'alert'
]
SUSPICIOUS_TLDS = ['.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.xyz', '.work', '.click']


def _heuristic_check(url):
    """Instant, dependency-free checks. Returns list of reasons found (empty if clean)."""
    reasons = []
    try:
        parsed = urlparse(url if '://' in url else 'http://' + url)
    except Exception:
        return ["Malformed URL"]

    host = (parsed.netloc or '').lower()
    full = url.lower()

    # IP address instead of domain name
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', host):
        reasons.append("Uses a raw IP address instead of a domain name")

    # @ symbol used to obscure real destination (e.g. real-bank.com@evil.com)
    if '@' in url:
        reasons.append("Contains '@' symbol, often used to disguise the real destination")

    # Punycode / homograph attack indicator
    if 'xn--' in host:
        reasons.append("Uses punycode encoding, often used for look-alike domains")

    # Brand name + suspicious keyword combo (typosquatting pattern)
    for brand in WATCHED_BRANDS:
        if brand in host:
            # if it's not the brand's real-looking domain, and has a suspicious keyword nearby
            for kw in SUSPICIOUS_KEYWORDS:
                if kw in host and host.count('.') >= 1:
                    reasons.append(f"Domain combines '{brand}' with '{kw}' - common phishing pattern")
                    break
            break

    # Suspicious/free TLDs frequently abused for scam sites
    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            reasons.append(f"Uses '{tld}', a domain extension frequently abused for scam sites")
            break

    # Excessive hyphens (typosquatting pattern, e.g. gt-bank-verify-secure.com)
    if host.count('-') >= 3:
        reasons.append("Unusually many hyphens in domain name - common in fake lookalike sites")

    return reasons


def _urlhaus_check(url):
    """Check against abuse.ch's URLhaus database. Free, no API key required."""
    try:
        resp = requests.post(URLHAUS_API, data={'url': url}, timeout=5)
        if resp.status_code != 200:
            return None
        data = resp.json()
        if data.get('query_status') == 'ok':
            threat = data.get('threat', 'malware/phishing')
            return f"Listed in URLhaus threat database as: {threat}"
        return []
    except Exception:
        return None  # treat network failure as "couldn't check", not "safe"


def _safe_browsing_check(url):
    """Check against Google Safe Browsing. Only runs if GOOGLE_SAFE_BROWSING_KEY is set."""
    api_key = os.environ.get('GOOGLE_SAFE_BROWSING_KEY')
    if not api_key:
        return None
    try:
        payload = {
            "client": {"clientId": "oga-zerotrust", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }
        resp = requests.post(f"{SAFE_BROWSING_API}?key={api_key}", json=payload, timeout=5)
        if resp.status_code != 200:
            return None
        matches = resp.json().get('matches', [])
        if matches:
            threat_type = matches[0].get('threatType', 'threat')
            return f"Flagged by Google Safe Browsing as: {threat_type}"
        return []
    except Exception:
        return None


def check_url(url):
    """
    Main entry point. Returns:
    {
        'verdict': 'dangerous' | 'suspicious' | 'safe' | 'unknown',
        'reasons': [str, ...],
        'sources_checked': [str, ...]
    }
    """
    if not url or not isinstance(url, str):
        return {'verdict': 'unknown', 'reasons': ['No URL provided'], 'sources_checked': []}

    sources_checked = []
    all_reasons = []

    # Layer 1: heuristics (always runs, instant)
    heuristic_reasons = _heuristic_check(url)
    sources_checked.append('heuristics')
    all_reasons.extend(heuristic_reasons)

    # Layer 2: URLhaus (free, no key needed)
    urlhaus_result = _urlhaus_check(url)
    if urlhaus_result is not None:
        sources_checked.append('urlhaus')
        if isinstance(urlhaus_result, str):
            all_reasons.append(urlhaus_result)
            # Known malware/phishing hit - this is definitive, no need to check further
            return {'verdict': 'dangerous', 'reasons': all_reasons, 'sources_checked': sources_checked}

    # Layer 3: Google Safe Browsing (optional, only if key configured)
    sb_result = _safe_browsing_check(url)
    if sb_result is not None:
        sources_checked.append('safe_browsing')
        if isinstance(sb_result, str):
            all_reasons.append(sb_result)
            return {'verdict': 'dangerous', 'reasons': all_reasons, 'sources_checked': sources_checked}

    if len(heuristic_reasons) >= 2:
        verdict = 'dangerous'
    elif len(heuristic_reasons) == 1:
        verdict = 'suspicious'
    else:
        verdict = 'safe'

    return {'verdict': verdict, 'reasons': all_reasons, 'sources_checked': sources_checked}
