"""Offline, dependency-free URL threat analyzer.

Public API (the only names callers should rely on)::

    ANALYZER_VERSION
    analyze(url, context=None) -> dict
    selftest() -> list[dict]

``analyze`` is a pure function: it performs no network I/O, touches no disk and
never mutates module state.  It never raises -- every input (``None``, ``""``,
binary junk, a 10 MB string, malformed URLs) yields a verdict dict with the
frozen key set::

    verdict, risk_score, confidence, categories, explanation,
    recommended_action, evidence, redirect_chain, ttl_seconds, engines

Signal table (name -> weight, severity, evidence kind).  Weights are summed and
clamped to 0..100, then two floors apply: any critical signal forces >= 75 and
any high signal forces >= 45.  A host on the built-in allowlist caps the score
at 10 unless a critical signal fired.

========================================  ======  ========  ==================
signal                                    weight  severity  evidence kind
========================================  ======  ========  ==================
denylist_hit                                 100  critical  blocklist_hit
brand_impersonation                           62  critical  brand_impersonation
at_obfuscation                                60  critical  obfuscation
homoglyph                                     55  critical  homoglyph
ip_literal_public_credentials                 55  critical  ip_literal
typosquat                                     50  high      typosquat
obfuscation (double-encoding/%00/RTL)         42  high      obfuscation
download_executable                           40  high      download
executable_tld (.zip/.mov used as a TLD)      35  high      download
ip_literal_public                             32  high      ip_literal
punycode_host                                 30  high      homoglyph
obfuscation_many (>= 6 %XX escapes)           30  medium    obfuscation
shortener                                     25  medium    shortener
redirect_param                                25  medium    redirect
ip_literal_encoded                            24  medium    ip_literal
suspicious_tld                                24  medium    tld
credential_keywords                        24-40  medium    lexical
http_with_credentials                         24  medium    lexical
high_entropy_host (Shannon > 3.8)             24  medium    lexical
adult_content                                 24  medium    lexical
subdomain_depth                               23  medium    lexical
excessive_length (> 200 chars)                23  medium    lexical
content_similarity (brand token in path)      23  medium    content_similarity
homoglyph_extended (Latin-extended chars)     12  low       homoglyph
suspicious_tld_low (.zip/.mov, see above)     12  low       tld
token_in_path                                 12  low       lexical
nonstandard_port                               8  low       lexical
insecure_scheme                                2  info      certificate
ip_literal_private                             4  info      ip_literal
allowlist                                      0  info      reputation
domain_age                                     0  info      domain_age
========================================  ======  ========  ==================
"""

from __future__ import annotations

import ipaddress
import os
import math
import re
from urllib.parse import parse_qsl, unquote, urlsplit

ANALYZER_VERSION = "1.0.0"

# --------------------------------------------------------------------------
# Embedded static reputation data (offline only -- never fetched).
# --------------------------------------------------------------------------

# Registrable domains that are treated as trustworthy.
_ALLOWLIST = frozenset(
    {
        # general purpose well-known sites
        "github.com",
        "githubusercontent.com",
        "wikipedia.org",
        "stackoverflow.com",
        "mozilla.org",
        "python.org",
        "cloudflare.com",
        "npmjs.com",
        "crates.io",
        "pypi.org",
        "archive.org",
        # legitimate domains of the brands in _BRANDS
        "paypal.com",
        "apple.com",
        "icloud.com",
        "microsoft.com",
        "office.com",
        "outlook.com",
        "google.com",
        "gmail.com",
        "amazon.com",
        "netflix.com",
        "facebook.com",
        "instagram.com",
        "whatsapp.com",
        "dhl.com",
        "fedex.com",
        "ups.com",
        "usps.com",
        "hsbc.com",
        "chase.com",
        "wellsfargo.com",
        "bankofamerica.com",
        "citibank.com",
        "santander.com",
        "barclays.com",
        "coinbase.com",
        "binance.com",
        "metamask.io",
        "kraken.com",
        "steampowered.com",
        "roblox.com",
        "linkedin.com",
        "adobe.com",
        "dropbox.com",
    }
)

# Brand token -> the domain that brand actually uses.  A brand token inside a
# host whose registrable domain is not the brand's domain is impersonation.
_BRANDS = {
    "paypal": "paypal.com",
    "apple": "apple.com",
    "appleid": "apple.com",
    "icloud": "icloud.com",
    "microsoft": "microsoft.com",
    "microsoftonline": "microsoft.com",
    "outlook": "outlook.com",
    "office365": "office.com",
    "google": "google.com",
    "googlemail": "google.com",
    "gmail": "gmail.com",
    "amazon": "amazon.com",
    "amazonaws": "amazon.com",
    "aws": "amazon.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "whatsapp": "whatsapp.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "ups": "ups.com",
    "usps": "usps.com",
    "hsbc": "hsbc.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
    "citibank": "citibank.com",
    "santander": "santander.com",
    "barclays": "barclays.com",
    "coinbase": "coinbase.com",
    "binance": "binance.com",
    "metamask": "metamask.io",
    "kraken": "kraken.com",
    "steam": "steampowered.com",
    "roblox": "roblox.com",
    "linkedin": "linkedin.com",
    "adobe": "adobe.com",
    "dropbox": "dropbox.com",
}

# A brand token of length 5 must sit on a non-letter boundary so that
# "steampowered" does not look like "steam" and "applesauce" not like "apple".
_BRAND_SHORT = frozenset(b for b in _BRANDS if len(b) == 5)
# Very short brand tokens ("ups", "aws", "dhl", "hsbc") are only reported when
# the rest of the host carries phishing context, so "ups-guide.example.com"
# and "lawsuit.example.com" stay clean.
_BRAND_TINY = frozenset(b for b in _BRANDS if len(b) <= 4)
_BRAND_ITEMS = tuple(sorted(_BRANDS.items()))

_SUSPICIOUS_TLDS = frozenset(
    {
        "top",
        "xyz",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "zip",
        "mov",
        "country",
        "kim",
        "work",
        "click",
        "link",
        "rest",
        "loan",
        "download",
        "review",
        "stream",
        "gdn",
        "racing",
        "win",
        "bid",
        "date",
        "faith",
        "party",
        "science",
        "cricket",
        "accountant",
        "men",
        "trade",
        "webcam",
    }
)

# .zip and .mov are real gTLDs that are also common file extensions.
_EXECUTABLE_TLDS = frozenset({"zip", "mov"})

_SHORTENERS = frozenset(
    {
        "bit.ly",
        "t.co",
        "tinyurl.com",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "shorturl.at",
        "rb.gy",
        "tiny.cc",
        "lnkd.in",
        "s.id",
        "trib.al",
        "bl.ink",
    }
)

_CREDENTIAL_KEYWORDS = frozenset(
    {
        "login",
        "signin",
        "sign-in",
        "verify",
        "verification",
        "account",
        "secure",
        "security",
        "update",
        "confirm",
        "banking",
        "wallet",
        "recovery",
        "unlock",
        "suspended",
        "billing",
        "invoice",
        "payment",
        "2fa",
        "otp",
        "password",
        "credential",
    }
)

_DOWNLOAD_EXT = frozenset(
    {"exe", "scr", "msi", "bat", "cmd", "ps1", "vbs", "jar", "apk", "dmg", "zip", "rar", "7z", "iso", "lnk"}
)

_REDIRECT_PARAMS = frozenset(
    {"url", "u", "q", "redirect", "redirect_uri", "target", "dest", "destination", "link", "next", "continue", "goto", "out", "r"}
)

_DENYLIST = frozenset({"malware.test", "phishing.test", "evil.example"})

# Words that make a host look like a deliberate brand lure.  Used only to
# decide whether a very short brand token ("ups", "aws") is intentional.
_PHISHY_CONTEXT = frozenset(
    set(_CREDENTIAL_KEYWORDS)
    | {
        "tracking", "track", "delivery", "parcel", "package", "shipment", "support", "service", "help",
        "alert", "notice", "info", "center", "centre", "care", "team", "office", "mail", "webmail",
        "docs", "drive", "share", "file", "files", "gift", "prize", "refund", "invoice", "tax",
        "customs", "fee", "fees", "hold", "pending", "id", "auth", "authorize",
    }
)

# Substring keywords: safe because they do not occur inside ordinary words.
# --- optional machine-learning classifier ---------------------------------
#
# A small logistic-regression model (see endpoint/ml_classifier.py). It is an
# ADDITIONAL signal, never a replacement for the rules.
#
# HONEST LIMITATION: the model is trained on a SYNTHETIC, constructed corpus,
# not on real telemetry, so its real-world accuracy is UNPROVEN. Its held-out
# score measures agreement with its own generator. The current version adds
# hashed character n-grams, but that does not establish field accuracy.
try:  # package import
    from .ml_classifier import predict_url as _ml_predict
except Exception:  # noqa: BLE001 - standalone import path
    try:
        from endpoint.ml_classifier import predict_url as _ml_predict
    except Exception:  # noqa: BLE001
            _ml_predict = None

_ML_ENABLED = os.environ.get("WARDEN_ML_DISABLE", "").strip() == ""
try:
    _ML_THRESHOLD = float(os.environ.get("WARDEN_ML_THRESHOLD", "0.85"))
except ValueError:
    _ML_THRESHOLD = 0.85
_ML_HIGH = 0.95
# Opt-in influence on the score. Default 0: the model is evidence, not a vote.
try:
    _ML_WEIGHT = max(0, int(os.environ.get("WARDEN_ML_WEIGHT", "0")))
except ValueError:
    _ML_WEIGHT = 0

_ADULT_KEYWORDS = frozenset(
    {"porn", "porno", "xxx", "hentai", "nsfw", "onlyfans", "camgirl", "sexcam",
     "redtube", "xvideos", "xnxx", "xhamster", "youporn", "brazzers", "chaturbate",
     "livejasmin", "bongacams", "stripchat", "spankbang", "porntrex", "nhentai"}
)

# Well-known adult sites, matched on the REGISTRABLE domain.
#
# A lexical heuristic cannot carry a blocker: "sex.example.com" and
# "redtube.example" both looked completely benign before this existed, while a
# substring rule would wrongly flag "essex.com" and "sussex.gov.uk". An explicit
# list has near-zero false positives, which matters far more for a blocker than
# recall -- blocking a legitimate site is the worse failure.
_ADULT_DOMAINS = frozenset(
    {
        "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com",
        "youporn.com", "brazzers.com", "chaturbate.com", "livejasmin.com",
        "bongacams.com", "stripchat.com", "spankbang.com", "eporner.com",
        "beeg.com", "txxx.com", "hqporner.com", "thumbzilla.com", "porntrex.com",
        "motherless.com", "efukt.com", "rule34.xxx", "e621.net", "nhentai.net",
        "hanime.tv", "javhd.com", "onlyfans.com", "fansly.com", "manyvids.com",
        "cam4.com", "camsoda.com", "myfreecams.com", "flirt4free.com",
        "adultfriendfinder.com", "ashleymadison.com", "seeking.com",
        "youjizz.com", "tube8.com", "xtube.com", "porn.com", "sex.com",
        "xhamster.desi", "hclips.com", "upornia.com", "vjav.com", "pornhd.com",
    }
)

# Label tokens matched EXACTLY against hyphen-separated DNS labels, so
# "sex.example.com" matches but "essex.com" and "sexed.com" do not.
_ADULT_TOKENS = frozenset(
    {
        "porn", "porno", "xxx", "sex", "sexy", "hentai", "nsfw", "nude", "nudes",
        "naked", "escort", "escorts", "milf", "bdsm", "fetish", "orgy", "anal",
        "creampie", "gangbang", "blowjob", "handjob", "cumshot", "bukkake",
        "dildo", "squirting", "stripper", "strippers", "camgirl", "camgirls",
        "webcam", "adult", "adults", "xxxvideo", "xxxvideos", "pornstar",
    }
)

# Public suffixes that occupy two labels, so the registrable domain is 3 labels.
_MULTIPART_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "co.jp", "ne.jp", "or.jp", "com.au", "net.au", "org.au",
        "co.nz", "com.br", "com.cn", "com.mx", "com.ar", "co.in", "co.za", "com.sg", "com.hk", "com.tw",
        "co.kr", "com.tr", "com.my", "co.id", "com.ph", "com.vn", "co.th", "com.sa", "com.eg", "com.ng",
        "co.il", "com.co", "com.pe", "com.ve", "com.uy", "com.ec", "co.cr", "com.do", "com.gt", "com.py",
    }
)

# Non-web schemes that are harmless enough to call benign.
_BENIGN_NON_WEB_SCHEMES = frozenset({"mailto", "tel", "sms", "callto", "geo", "news", "irc", "ircs", "xmpp", "skype"})

# --------------------------------------------------------------------------
# Signal table: name -> (weight, severity, evidence kind, evidence summary)
# --------------------------------------------------------------------------

_SIGNALS = {
    "denylist_hit": (100, "critical", "blocklist_hit", "Host matches the built-in denylist"),
    "brand_impersonation": (62, "critical", "brand_impersonation", "Brand name in host does not match the brand's real domain"),
    "at_obfuscation": (60, "critical", "obfuscation", "An '@' in the authority hides the real host"),
    "homoglyph": (55, "critical", "homoglyph", "Host mixes look-alike character scripts"),
    "ip_literal_public_credentials": (55, "critical", "ip_literal", "Public IP address host combined with credential wording"),
    "typosquat": (50, "high", "typosquat", "Domain is a near-copy of a well-known domain"),
    "obfuscation": (42, "high", "obfuscation", "Address uses double-encoding, NUL or bidirectional control characters"),
    "download_executable": (40, "high", "download", "Path points at a downloadable executable or archive"),
    "executable_tld": (35, "high", "download", "File extension used as the site's top-level domain"),
    "ip_literal_public": (32, "high", "ip_literal", "Host is a raw public IP address"),
    "punycode_host": (30, "high", "homoglyph", "Host uses punycode (xn--) encoding"),
    "obfuscation_many": (30, "medium", "obfuscation", "Address contains many percent escapes"),
    "shortener": (25, "medium", "shortener", "Host is a URL shortener; true destination is unknown"),
    "redirect_param": (25, "medium", "redirect", "A query parameter carries a second URL"),
    "ip_literal_encoded": (24, "medium", "ip_literal", "Host is a coded numeric address"),
    "suspicious_tld": (24, "medium", "tld", "Top-level domain is frequently abused"),
    "credential_keywords": (24, "medium", "lexical", "Address uses account/login/payment wording"),
    "http_with_credentials": (24, "medium", "lexical", "Plain http address that also asks for credentials"),
    "high_entropy_host": (24, "medium", "lexical", "Host label looks randomly generated"),
    "adult_content": (24, "medium", "lexical", "Address suggests adult content"),
    "adult_domain": (40, "high", "reputation", "Domain is a known adult site"),
    # EVIDENCE ONLY by default: weight 0, severity "info", so the model cannot
    # move the score, set a severity floor, or change a verdict. It contributes a
    # category (`ml`) and an evidence line, so a user who has audited it can opt
    # in with block_categories = ["ml"].
    #
    # Why so cautious: synthetic labels cannot establish a real-world
    # false-positive rate, regardless of feature sophistication.
    # Raise WARDEN_ML_WEIGHT (see below) only after a real false-positive audit.
    "ml_risk": (0, "info", "reputation", "A statistical model considers this address slightly risky"),
    "ml_risk_high": (0, "info", "reputation", "A statistical model considers this address risky"),
    "subdomain_depth": (23, "medium", "lexical", "Unusually deep subdomain chain"),
    "excessive_length": (23, "medium", "lexical", "URL is unusually long"),
    "content_similarity": (23, "medium", "content_similarity", "Path mentions a brand this site does not own"),
    "homoglyph_extended": (12, "low", "homoglyph", "Host contains non-ASCII Latin letters"),
    "suspicious_tld_low": (12, "low", "tld", "File-extension TLD also listed as frequently abused"),
    "token_in_path": (12, "low", "lexical", "Path contains a long random-looking token"),
    "nonstandard_port": (8, "low", "lexical", "Non-standard network port"),
    "ip_literal_private": (4, "info", "ip_literal", "Host is a private or link-local IP address"),
    "insecure_scheme": (2, "info", "certificate", "Address does not use a secure (https) connection"),
    "allowlist": (0, "info", "reputation", "Host is on the built-in allowlist of well-known sites"),
    "domain_age": (0, "info", "domain_age", "Domain age could not be checked offline"),
}

_SIGNAL_PLAIN = {
    "denylist_hit": "This address is already on our list of known bad websites.",
    "brand_impersonation": "The address uses a company name, but it is not that company's real website.",
    "at_obfuscation": "The address has an @ sign in it. The real website is written after the @ sign, and it is not what the link appears to show.",
    "homoglyph": "The address uses look-alike letters from another alphabet to fake a well-known website name.",
    "ip_literal_public_credentials": "The link goes to a raw number address and asks for login or payment details. Real companies do not do this.",
    "typosquat": "The website name is a near copy of a well-known name, with a small change meant to fool you.",
    "obfuscation": "The address is written in a scrambled way that hides where it really goes.",
    "download_executable": "The link ends in a file that can install or run a program on your computer.",
    "executable_tld": "The website ending is normally a file type, not a website ending.",
    "ip_literal_public": "The link goes to a raw number address instead of a website name.",
    "punycode_host": "The address uses a coded international name, which is often used to fake another website.",
    "obfuscation_many": "The address is full of coded characters, which is often used to hide where it really goes.",
    "shortener": "This is a shortened link, so the real destination is hidden from you.",
    "redirect_param": "The link carries another web address inside it and quietly sends you there.",
    "ip_literal_encoded": "The link uses a coded number address instead of a website name.",
    "suspicious_tld": "The website ending is cheap to buy and is often used by scammers.",
    "credential_keywords": "The link talks about logins, accounts or payments and asks you to confirm your details.",
    "http_with_credentials": "The page is not protected with a secure connection, so anything you type could be seen.",
    "high_entropy_host": "The website name looks randomly generated, which is common for throwaway sites.",
    "adult_content": "This link appears to lead to adult content.",
    "adult_domain": "This is a well-known adult website.",
    "ml_risk": "A pattern-matching model thinks this address looks risky.",
    "ml_risk_high": "A pattern-matching model is confident this address is risky.",
    "subdomain_depth": "The address has an unusual number of extra words in front of the website name.",
    "excessive_length": "The link is unusually long, which is often used to hide the real destination.",
    "content_similarity": "The page address mentions a company name that does not own this website.",
    "homoglyph_extended": "The address contains special letters. That is normal in some languages, but it can also be used to fake a name.",
    "suspicious_tld_low": "The website ending is normally a file type, and it is often used for unwanted downloads.",
    "token_in_path": "The link contains a long random code, which can be used to track you or to hide the destination.",
    "nonstandard_port": "The link connects in an unusual way, which is common on home-made servers.",
    "ip_literal_private": "The link points to an address on a private network, which only means anything on your own network.",
    "insecure_scheme": "The link is not protected with a secure connection.",
    "allowlist": "This address belongs to a well-known, trusted website.",
    "domain_age": "We could not check how old this website is.",
}

# Order in which plain-language findings are reported (most important first).
_PLAIN_ORDER = (
    "denylist_hit",
    "brand_impersonation",
    "homoglyph",
    "typosquat",
    "at_obfuscation",
    "ip_literal_public_credentials",
    "punycode_host",
    "obfuscation",
    "obfuscation_many",
    "download_executable",
    "executable_tld",
    "ip_literal_public",
    "ip_literal_encoded",
    "shortener",
    "redirect_param",
    "suspicious_tld",
    "suspicious_tld_low",
    "credential_keywords",
    "http_with_credentials",
    "content_similarity",
    "homoglyph_extended",
    "high_entropy_host",
    "adult_content",
    "excessive_length",
    "subdomain_depth",
    "token_in_path",
    "nonstandard_port",
    "insecure_scheme",
    "ip_literal_private",
    "allowlist",
)

_CONFIDENCE_STEP = {"low": 0.03, "medium": 0.07, "high": 0.18, "critical": 0.25}

_PHISHING_LIKE = frozenset({"brand_impersonation", "typosquat", "homoglyph", "at_obfuscation"})

# --------------------------------------------------------------------------
# Compiled patterns
# --------------------------------------------------------------------------

_RE_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")
_RE_PERCENT = re.compile(r"%[0-9A-Fa-f]{2}")
_RE_DOUBLE_ENCODE = re.compile(r"%25[0-9A-Fa-f]{2}")
_RE_WS = re.compile(r"\s+")
_RE_DOWNLOAD = re.compile(r"\.(" + "|".join(sorted(_DOWNLOAD_EXT)) + r")(?:$|[?#/])", re.IGNORECASE)
_RE_TOKEN = re.compile(r"^[A-Za-z0-9_\-~+/=]{20,}$")
_RE_HEX = re.compile(r"^[0-9A-Fa-f]{20,}$")
_RE_NUMERIC_HOST = re.compile(r"^(?:0[xX][0-9A-Fa-f]+|[0-9]{8,12})$")
_RE_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_RE_CTRL = re.compile("[\x00-\x1f\x7f-\x9f]")
_RE_KEYWORD = re.compile("|".join(sorted((re.escape(k) for k in _CREDENTIAL_KEYWORDS), key=len, reverse=True)))

_BRAND_REGEX = tuple(
    (re.compile(r"(?<![a-z])" + re.escape(b) + r"(?![a-z])"), b, d) for b, d in _BRAND_ITEMS if b in _BRAND_SHORT
)
_BRAND_PATH_TOKENS = tuple(b for b in sorted(_BRANDS) if len(b) >= 6)

_CONTROL_TRANS = {
    c: None
    for c in list(range(0x00, 0x20))
    + [0x7F]
    + list(range(0x80, 0xA0))
    + list(range(0x200B, 0x2010))
    + list(range(0x202A, 0x202F))
    + list(range(0x2066, 0x206A))
    + [0xFEFF]
}

_SCRIPT_RANGES = (
    ("cyrillic", 0x0400, 0x052F),
    ("greek", 0x0370, 0x03FF),
    ("greek", 0x1F00, 0x1FFF),
    ("armenian", 0x0530, 0x058F),
    ("hebrew", 0x0590, 0x05FF),
    ("arabic", 0x0600, 0x06FF),
    ("latin", 0x00C0, 0x024F),
)


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------


def _coerce(value):
    """Turn any input into a bounded str without ever raising."""
    if isinstance(value, str):
        return value[:8192]
    if isinstance(value, (bytes, bytearray, memoryview)):
        try:
            return bytes(value[:8192]).decode("utf-8", "replace")
        except Exception:
            return ""
    try:
        return str(value)[:8192]
    except Exception:
        return ""


def _sanitize(value):
    """Strip control/bidi characters and shorten, for safe echoing."""
    text = _coerce(value).translate(_CONTROL_TRANS)
    text = _RE_WS.sub(" ", text).strip()
    if len(text) > 300:
        text = text[:297] + "..."
    return text


def _entropy(text):
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    size = len(text)
    total = 0.0
    for count in counts.values():
        p = count / size
        total -= p * math.log2(p)
    return total


def _levenshtein(a, b):
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    previous = list(range(lb + 1))
    for i in range(1, la + 1):
        current = [i] + [0] * lb
        ca = a[i - 1]
        for j in range(1, lb + 1):
            cost = 0 if ca == b[j - 1] else 1
            best = previous[j] + 1
            if current[j - 1] + 1 < best:
                best = current[j - 1] + 1
            if previous[j - 1] + cost < best:
                best = previous[j - 1] + cost
            current[j] = best
        previous = current
    return previous[lb]


def _registrable(host):
    if not host:
        return ""
    labels = host.split(".")
    if len(labels) < 2:
        return host
    if ".".join(labels[-2:]) in _MULTIPART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _tld(registrable):
    if "." not in registrable:
        return ""
    return registrable.rsplit(".", 1)[-1]


def _as_ip(host):
    if not host:
        return None
    try:
        return ipaddress.ip_address(host)
    except Exception:
        return None


def _scripts_in(text):
    found = set()
    for ch in text:
        code = ord(ch)
        if code < 0x80:
            if ch.isalpha():
                found.add("latin")
            continue
        placed = False
        for name, low, high in _SCRIPT_RANGES:
            if low <= code <= high:
                found.add(name)
                placed = True
                break
        if not placed:
            found.add("other")
    return found


def _decode_punycode(host):
    out = []
    try:
        for label in host.split("."):
            if label.startswith("xn--"):
                out.append(label.encode("ascii", "ignore").decode("idna"))
            else:
                out.append(label)
    except Exception:
        return ""
    return ".".join(out)


def _brand_hit(host, components, has_context):
    """Return (brand, legit_domain) for a brand lure, else None.

    Four ordered rules:
      1. the brand's real domain embedded in the host ("paypal.com.evil.tk");
      2. long tokens (>= 6 chars) as a plain substring;
      3. 5-char tokens on a non-letter boundary;
      4. very short tokens only when a phishing context word is also present.
    """
    for brand, legit in _BRAND_ITEMS:
        if legit in host:
            return brand, legit
    for brand, legit in _BRAND_ITEMS:
        if len(brand) >= 6:
            if brand in host:
                return brand, legit
    for pattern, brand, legit in _BRAND_REGEX:
        if pattern.search(host):
            return brand, legit
    if has_context:
        for brand, legit in _BRAND_ITEMS:
            if brand in _BRAND_TINY and brand in components:
                return brand, legit
    return None


def _parse(text):
    try:
        parts = urlsplit(text)
    except Exception:
        return None
    try:
        host = (parts.hostname or "").strip().lower()
    except Exception:
        host = ""
    if host.endswith("."):
        host = host[:-1]
    try:
        port = parts.port
    except Exception:
        port = None
    return {
        "scheme": (parts.scheme or "").lower(),
        "host": host,
        "port": port,
        "netloc": parts.netloc or "",
        "path": parts.path or "",
        "query": parts.query or "",
    }


def _extract_redirect(parsed):
    """Return (param_name, target_url) when the query carries another URL."""
    if not parsed["query"]:
        return None
    try:
        pairs = parse_qsl(parsed["query"], keep_blank_values=True, max_num_fields=64)
    except Exception:
        pairs = []
    for name, value in pairs:
        if name.strip().lower() not in _REDIRECT_PARAMS:
            continue
        target = (value or "").strip()
        if target.startswith("//"):
            target = (parsed["scheme"] or "https") + ":" + target
        if target.lower().startswith(("http://", "https://")):
            return name.strip(), target
    return None


def _looks_like_bare_host(text):
    if not text or any(ch.isspace() for ch in text) or "://" in text:
        return False
    head = text.split("/", 1)[0]
    return "." in head and len(head) >= 4


def _typosquat_hit(registrable):
    """Return (matched_domain, distance) if registrable is a near-copy."""
    if not registrable or registrable in _ALLOWLIST:
        return None
    labels = registrable.split(".")
    sld = labels[-2] if len(labels) >= 2 else registrable
    for known in sorted(_ALLOWLIST):
        if registrable == known:
            continue
        if abs(len(registrable) - len(known)) <= 2:
            distance = _levenshtein(registrable, known)
            if 1 <= distance <= 2:
                return known, distance
        known_labels = known.split(".")
        known_sld = known_labels[-2] if len(known_labels) >= 2 else known
        if _tld(registrable) != _tld(known) and abs(len(sld) - len(known_sld)) <= 1:
            distance = _levenshtein(sld, known_sld)
            if 1 <= distance <= 2:
                return known, distance
    return None


# --------------------------------------------------------------------------
# Core analysis
# --------------------------------------------------------------------------


def _analyze_http(text, context, depth, seen):
    """Score one http(s) URL.  Returns an internal result dict."""
    parsed = _parse(text)
    if parsed is None or not parsed["host"]:
        return None

    raw_host = parsed["host"]
    host = unquote(raw_host) if "%" in raw_host else raw_host
    if host.endswith("."):
        host = host[:-1]
    registrable = _registrable(host)
    allowlisted = bool(registrable) and registrable in _ALLOWLIST
    sanitized = _sanitize(text)

    evidence = []
    signals = set()
    plain = {}
    categories = []
    flags = {"critical": False, "high": False}
    total = 0

    # Client-supplied provenance flags (SRS 5.4.2). `host_only` marks an
    # observation produced by passive network metadata, where a raw IP is the
    # *expected* shape rather than a lure -- see the IP-literal block below.
    client_flags = set()
    if isinstance(context, dict):
        raw_flags = context.get("flags")
        if isinstance(raw_flags, (list, tuple, set)):
            client_flags = {str(f) for f in raw_flags}
    host_only = "host_only" in client_flags

    def add(name, detail=None, plain_override=None, category=None, weight=None, floor=True):
        nonlocal total
        if name in signals:
            return
        base_weight, severity, kind, summary = _SIGNALS[name]
        signals.add(name)
        total += base_weight if weight is None else weight
        # `floor=False` records a finding without letting its severity raise the
        # minimum score. Used when context makes a signal non-evidential (e.g. a
        # raw IP observed as passive network metadata).
        if floor:
            if severity == "critical":
                flags["critical"] = True
            elif severity == "high":
                flags["high"] = True
        evidence.append(
            {
                "kind": kind,
                "summary": summary,
                "severity": severity,
                "detail": detail if isinstance(detail, dict) else {},
            }
        )
        plain[name] = plain_override or _SIGNAL_PLAIN.get(name, summary)
        if category and category not in categories:
            categories.append(category)

    # --- credentials / keywords -------------------------------------------
    haystack = (host + parsed["path"] + "?" + parsed["query"]).lower()
    keyword_hits = sorted({m.group(0) for m in _RE_KEYWORD.finditer(haystack)})
    has_credentials = bool(keyword_hits)

    # --- denylist ----------------------------------------------------------
    for banned in sorted(_DENYLIST):
        if host == banned or host.endswith("." + banned) or registrable == banned:
            add("denylist_hit", {"host": host, "match": banned}, category="policy_block")
            break

    # --- '@' in the authority ---------------------------------------------
    if "@" in parsed["netloc"]:
        visible = parsed["netloc"].split("@", 1)[0]
        add(
            "at_obfuscation",
            {"visible_part": _sanitize(visible)[:80], "real_host": host},
            category="obfuscation",
        )

    # --- IP literal hosts --------------------------------------------------
    address = _as_ip(host)
    if address is not None:
        if address.is_private or address.is_loopback or address.is_link_local or address.is_reserved or address.is_multicast or address.is_unspecified:
            add("ip_literal_private", {"host": host, "scope": "private"}, category="ip_literal")
        elif has_credentials:
            add(
                "ip_literal_public_credentials",
                {"host": host, "scope": "public", "keywords": keyword_hits[:6]},
                category="ip_literal",
            )
        elif host_only:
            # Passive network metadata: this IP *is* the observation, so it is
            # not evidence of anything. Scoring it would flag every CDN address
            # as suspicious, which is precisely the alert fatigue SRS 8.5 warns
            # about. Keep the evidence for transparency, score it zero.
            add(
                "ip_literal_public",
                {"host": host, "scope": "public", "via": "network_metadata"},
                plain_override=(
                    "This is the network address of a connection observed in the "
                    "background, not a link you opened. There is no website name to check."
                ),
                category="ip_literal",
                weight=0,
                floor=False,
            )
        else:
            add("ip_literal_public", {"host": host, "scope": "public"}, category="ip_literal")
    elif _RE_NUMERIC_HOST.match(host):
        add("ip_literal_encoded", {"host": host, "style": "decimal_or_hex"}, category="ip_literal")

    # Snapshot the rule-based state BEFORE the advisory model runs, so the model
    # can nudge the score but never change what the verdict means. Without this
    # an ML hit on an adult site reclassified it from "adult" to "suspicious",
    # silently breaking a blocker keyed on the adult verdict.
    rule_score = total
    rule_flags = dict(flags)

    # --- machine-learning classifier ---------------------------------------
    #
    # Deliberately last: it is advisory, and the rules above are explainable in
    # a way a learned weight is not.
    if _ML_ENABLED and _ml_predict is not None:
        try:
            ml = _ml_predict(text)
            probability = float(ml.get("probability", 0.0))
        except Exception:  # noqa: BLE001 - a model must never break analysis
            probability = 0.0
        if probability >= _ML_THRESHOLD:
            high = probability >= _ML_HIGH
            add(
                "ml_risk_high" if high else "ml_risk",
                {"probability": round(probability, 4), "model": "logreg-charngram-v4"},
                category="ml",
                weight=_ML_WEIGHT or 0,
            )

    # --- subdomain depth ---------------------------------------------------
    if address is None and host:
        labels = host.split(".")
        suffix_labels = 3 if ".".join(labels[-2:]) in _MULTIPART_SUFFIXES and len(labels) >= 3 else 2
        subdomains = max(0, len(labels) - suffix_labels)
        if subdomains >= 4 or len(labels) >= 5:
            add(
                "subdomain_depth",
                {"labels": len(labels), "subdomains": subdomains, "host": host},
                category="subdomain_depth",
            )

    # --- non-standard port -------------------------------------------------
    if parsed["port"] is not None and parsed["port"] not in (80, 443, 8080):
        add("nonstandard_port", {"port": parsed["port"]}, category="nonstandard_port")

    # --- obfuscation -------------------------------------------------------
    lower_text = text.lower()
    has_bidi = bool(_RE_BIDI.search(text))
    decoded_ctrl = bool(_RE_CTRL.search(unquote(text))) if "%" in text else bool(_RE_CTRL.search(text))
    if _RE_DOUBLE_ENCODE.search(text) or "%00" in lower_text or has_bidi or decoded_ctrl:
        techniques = []
        if _RE_DOUBLE_ENCODE.search(text):
            techniques.append("double_encoding")
        if "%00" in lower_text:
            techniques.append("nul_byte")
        if has_bidi:
            techniques.append("bidi_override")
        if decoded_ctrl:
            techniques.append("decoded_control_characters")
        add(
            "obfuscation",
            {"techniques": techniques, "escapes": len(_RE_PERCENT.findall(text))},
            category="obfuscation",
        )
    elif len(_RE_PERCENT.findall(text)) >= 6:
        add(
            "obfuscation_many",
            {"escapes": len(_RE_PERCENT.findall(text))},
            category="obfuscation",
        )

    # --- length and host entropy ------------------------------------------
    if len(text) > 200:
        add("excessive_length", {"length": len(text)}, category="long_url")
    if address is None and host:
        for label in host.split("."):
            if len(label) >= 12 and not ("-" in label and not any(ch.isdigit() for ch in label)):
                score = _entropy(label)
                if score > 3.8:
                    add(
                        "high_entropy_host",
                        {"label": label[:80], "entropy_bits_per_char": round(score, 2), "length": len(label)},
                        category="high_entropy_host",
                    )
                    break

    # --- credential keywords ----------------------------------------------
    if keyword_hits:
        count = len(keyword_hits)
        add(
            "credential_keywords",
            {"keywords": keyword_hits[:8], "count": count},
            category="credential_harvesting",
            weight=min(24 + 6 * (count - 1), 40),
        )

    # --- downloads ---------------------------------------------------------
    match = _RE_DOWNLOAD.search(parsed["path"])
    if match:
        add(
            "download_executable",
            {"extension": match.group(1).lower(), "path": _sanitize(parsed["path"])[:160]},
            category="download",
        )
    tld = _tld(registrable)
    if tld in _EXECUTABLE_TLDS:
        add("executable_tld", {"tld": tld, "domain": registrable}, category="download")

    # --- reputation: TLD, shortener, allowlist -----------------------------
    if tld in _SUSPICIOUS_TLDS:
        if tld in _EXECUTABLE_TLDS:
            add("suspicious_tld_low", {"tld": tld, "domain": registrable}, category="suspicious_tld")
        else:
            add("suspicious_tld", {"tld": tld, "domain": registrable}, category="suspicious_tld")
        add(
            "domain_age",
            {"domain": registrable, "age_days": None, "reason": "offline"},
        )

    if registrable in _SHORTENERS:
        add("shortener", {"host": host, "destination": "unknown"}, category="shortener")

    if allowlisted:
        add("allowlist", {"domain": registrable}, category="allowlisted")

    # --- homoglyph / punycode ---------------------------------------------
    if any(ord(ch) > 0x7F for ch in host):
        scripts = _scripts_in(host)
        mixed = "latin" in scripts and bool(scripts - {"latin"})
        non_latin_only = bool(scripts) and "latin" not in scripts
        if mixed or non_latin_only:
            add(
                "homoglyph",
                {"host": host[:120], "scripts": sorted(scripts)},
                category="homoglyph",
            )
        else:
            add(
                "homoglyph_extended",
                {"host": host[:120], "scripts": sorted(scripts)},
                category="homoglyph",
            )
    elif any(label.startswith("xn--") for label in host.split(".")):
        decoded_host = _decode_punycode(host)
        decoded_scripts = _scripts_in(decoded_host) if decoded_host else set()
        if decoded_host and "latin" in decoded_scripts and bool(decoded_scripts - {"latin"}):
            add(
                "homoglyph",
                {"host": host[:120], "decoded": decoded_host[:120], "scripts": sorted(decoded_scripts)},
                category="homoglyph",
            )
        else:
            add(
                "punycode_host",
                {"host": host[:120], "decoded": (decoded_host or "")[:120]},
                category="homoglyph",
            )

    # --- brand impersonation ----------------------------------------------
    brand_hit = None
    if not allowlisted and host:
        components = set(re.split(r"[^a-z0-9]+", host))
        has_context = has_credentials or bool(components & _PHISHY_CONTEXT)
        brand_hit = _brand_hit(host, components, has_context)
    if brand_hit is not None:
        brand, legit = brand_hit
        add(
            "brand_impersonation",
            {"brand": brand, "expected_domain": legit, "observed_domain": registrable or host},
            plain_override="The address uses the name %s, but it is not %s's real website." % (brand, brand),
            category="brand_impersonation",
        )

    # --- typosquatting -----------------------------------------------------
    if not allowlisted and not (signals & {"brand_impersonation", "homoglyph"}) and registrable:
        squatted = _typosquat_hit(registrable)
        if squatted is not None:
            known, distance = squatted
            add(
                "typosquat",
                {"domain": registrable, "looks_like": known, "edit_distance": distance},
                plain_override="The website name is a near copy of %s, with a small change meant to fool you." % known,
                category="typosquat",
            )

    # --- brand token inside the path (content similarity) ------------------
    if not allowlisted and brand_hit is None:
        lower_path = parsed["path"].lower()
        for token in _BRAND_PATH_TOKENS:
            if token in lower_path:
                add(
                    "content_similarity",
                    {"brand": token, "path": _sanitize(parsed["path"])[:160], "host": host},
                    category="brand_impersonation",
                )
                break

    # --- redirector parameters --------------------------------------------
    redirect = _extract_redirect(parsed)
    if redirect is not None:
        add(
            "redirect_param",
            {"param": redirect[0], "target": _sanitize(redirect[1])[:200]},
            category="redirect",
        )

    # --- token-like path segments -----------------------------------------
    segments = [seg for seg in parsed["path"].split("/") if seg]
    token_reason = None
    for seg in segments:
        if len(seg) >= 20 and _RE_TOKEN.match(seg):
            if _RE_HEX.match(seg):
                token_reason = {"reason": "hex_token", "sample": seg[:40], "length": len(seg)}
                break
            if any(ch.isdigit() for ch in seg) and any(ch.isalpha() for ch in seg) and _entropy(seg) > 3.5:
                token_reason = {"reason": "high_entropy_token", "sample": seg[:40], "length": len(seg)}
                break
    if token_reason is None and len(segments) >= 10:
        token_reason = {"reason": "deep_path", "segments": len(segments)}
    if token_reason is not None:
        add("token_in_path", token_reason, category="high_entropy_path")

    # --- adult content -----------------------------------------------------
    if registrable in _ADULT_DOMAINS:
        add("adult_domain", {"domain": registrable}, category="adult_content")
    else:
        # Exact label tokens first: "sex.example.com" matches, "essex.com" and
        # "sexed.com" do not.
        label_tokens = {
            tok for label in host.split(".") for tok in label.split("-") if tok
        }
        matched = label_tokens & _ADULT_TOKENS
        if matched:
            add("adult_content", {"token": sorted(matched)[0]}, category="adult_content")
        else:
            haystack = host + parsed["path"].lower()
            for word in sorted(_ADULT_KEYWORDS):
                if word in haystack:
                    add("adult_content", {"keyword": word}, category="adult_content")
                    break

    # --- transport ---------------------------------------------------------
    if parsed["scheme"] == "http":
        if has_credentials:
            add(
                "http_with_credentials",
                {"scheme": "http", "keywords": keyword_hits[:6]},
                category="insecure_scheme",
            )
        add("insecure_scheme", {"scheme": "http"}, category="insecure_scheme")

    chain = [sanitized]
    if registrable in _SHORTENERS:
        chain.append("<destination unknown: shortened link>")

    result = {
        "score": total,
        "evidence": evidence,
        "signals": signals,
        "plain": plain,
        "categories": categories,
        "allowlisted": allowlisted,
        "chain": chain,
        "host": host,
        "registrable": registrable,
        "flags": flags,
        "rule_score": rule_score,
        "rule_flags": rule_flags,
    }

    # --- unwrap one level of redirector parameter -------------------------
    if redirect is not None and depth < 2:
        target = redirect[1]
        key = target[:512]
        if key not in seen:
            inner = _analyze_http(target, context, depth + 1, seen + (key,))
            if inner is not None:
                merged_score = max(result["score"], inner["score"])
                if inner["allowlisted"] and inner["score"] <= 10:
                    merged_score = min(merged_score, 20)
                merged_signals = result["signals"] | inner["signals"]
                merged_flags = {
                    "critical": result["flags"]["critical"] or inner["flags"]["critical"],
                    "high": result["flags"]["high"] or inner["flags"]["high"],
                }
                merged_categories = list(result["categories"])
                for cat in inner["categories"]:
                    if cat not in merged_categories:
                        merged_categories.append(cat)
                take_inner = inner["score"] > result["score"]
                result = {
                    "score": merged_score,
                    "evidence": result["evidence"] + inner["evidence"],
                    "signals": merged_signals,
                    "plain": {**result["plain"], **inner["plain"]},
                    "categories": merged_categories,
                    "allowlisted": result["allowlisted"] and inner["allowlisted"],
                    "chain": result["chain"] + inner["chain"],
                    "host": inner["host"] if take_inner else result["host"],
                    "registrable": inner["registrable"] if take_inner else result["registrable"],
                    "flags": merged_flags,
                }

    # --- severity floors ---------------------------------------------------
    if result["flags"]["critical"]:
        result["score"] = max(result["score"], 75)
    elif result["flags"]["high"]:
        result["score"] = max(result["score"], 45)
    return result


def _explain(result, verdict, allowlisted):
    findings = []
    for name in _PLAIN_ORDER:
        if name in result["plain"]:
            findings.append(result["plain"][name])
        if len(findings) == 3:
            break
    closings = {
        "blocked_by_policy": "Do not open it.",
        "phishing": "Do not open it, and never type your password or card details.",
        "malware_distribution": "Do not open it or download anything from it.",
        "scam": "Do not open it and do not send money or personal details.",
        "suspicious": "Be careful. If you were not expecting this link, do not open it.",
        "unknown": "We could not confirm that it is safe, so be careful.",
        "adult": "Open it only if you mean to view adult material.",
        "benign": "Nothing looks wrong with it." if not allowlisted else "It is safe to open.",
    }
    text = " ".join(findings)
    if text:
        text += " " + closings[verdict]
    else:
        text = closings[verdict]
    if len(text) > 600:
        text = text[:597].rstrip() + "..."
    return text


def _finalize(result, context):
    score = int(result["score"])
    signals = result["signals"]
    flags = result["flags"]
    allowlisted = result["allowlisted"]

    if allowlisted and not flags["critical"]:
        score = min(score, 10)
    score = max(0, min(100, score))

    notable = [e for e in result["evidence"] if e["severity"] != "info"]
    confidence = 0.35
    for item in notable:
        confidence += _CONFIDENCE_STEP[item["severity"]]
    confidence = min(confidence, 0.95)
    if allowlisted:
        confidence = max(confidence, 0.93)
    if not notable:
        confidence = max(confidence, 0.82)
    bonus = 0.0
    if isinstance(context, dict):
        hints = context.get("flags")
        if isinstance(hints, (list, tuple)):
            for hint in hints:
                name = str(hint).strip().lower()
                if name == "mixed_script_host" and "homoglyph" in signals:
                    bonus += 0.03
                elif name == "punycode_host" and ("punycode_host" in signals or "homoglyph" in signals):
                    bonus += 0.03
    confidence = round(min(0.98, confidence + bonus), 2)

    phishing_like = bool(signals & _PHISHING_LIKE)
    download = "download_executable" in signals or "executable_tld" in signals
    scam_ish = ("suspicious_tld" in signals) and ("credential_keywords" in signals) and not allowlisted

    # The model contributes 0 by default, so score and verdict cannot disagree.
    # If WARDEN_ML_WEIGHT is raised, both move together -- a score of 69 beside a
    # "benign" verdict would be worse than either extreme.
    verdict_score = score

    if "denylist_hit" in signals:
        verdict = "blocked_by_policy"
        score = 100
    elif phishing_like:
        verdict = "phishing"
        score = max(score, 75)
    elif download and verdict_score >= 70:
        verdict = "malware_distribution"
    elif verdict_score >= 75 and "credential_keywords" in signals:
        verdict = "phishing"
    elif verdict_score >= 60 and scam_ish:
        verdict = "scam"
    elif "adult_domain" in signals:
        # Deterministic: a blocker keyed on this verdict must be predictable.
        verdict = "adult"
    elif (
        "adult_content" in signals
        # Rule-based state only: the advisory model must not reclassify adult
        # content, or a blocker keyed on the adult verdict silently stops firing.
        and result.get("rule_score", score) < 45
        and not (
            result.get("rule_flags", flags)["critical"]
            or result.get("rule_flags", flags)["high"]
            or "credential_keywords" in signals
        )
    ):
        verdict = "adult"
    elif verdict_score >= 45:
        verdict = "suspicious"
    elif 20 <= verdict_score <= 44 and confidence < 0.5:
        verdict = "unknown"
    else:
        verdict = "benign"

    if verdict == "blocked_by_policy":
        action = "block"
    elif allowlisted:
        action = "allow"
    elif score >= 75:
        action = "block"
    elif score >= 60:
        action = "quarantine" if verdict == "malware_distribution" else "block"
    elif score >= 45:
        action = "warn"
    else:
        action = "allow"

    if verdict == "benign":
        ttl = 86400
    elif verdict == "unknown":
        ttl = 300
    else:
        ttl = 3600

    explanation = _explain(result, verdict, allowlisted)

    return {
        "verdict": verdict,
        "risk_score": int(score),
        "confidence": float(confidence),
        "categories": list(result["categories"]) or ["clean"],
        "explanation": explanation,
        "recommended_action": action,
        "evidence": list(result["evidence"]),
        "redirect_chain": list(result["chain"]),
        "ttl_seconds": int(ttl),
        "engines": {"lexical": ANALYZER_VERSION, "heuristics": ANALYZER_VERSION},
    }


def _engines():
    return {"lexical": ANALYZER_VERSION, "heuristics": ANALYZER_VERSION}


def _simple_result(verdict, score, confidence, categories, explanation, chain, action=None, ttl=None):
    if action is None:
        action = "allow" if score < 45 else ("block" if score >= 75 else "warn")
    if ttl is None:
        if verdict == "benign":
            ttl = 86400
        elif verdict == "unknown":
            ttl = 300
        else:
            ttl = 3600
    return {
        "verdict": verdict,
        "risk_score": int(max(0, min(100, score))),
        "confidence": float(max(0.0, min(1.0, confidence))),
        "categories": list(categories) or ["clean"],
        "explanation": explanation[:600],
        "recommended_action": action,
        "evidence": [],
        "redirect_chain": list(chain),
        "ttl_seconds": int(ttl),
        "engines": _engines(),
    }


def _fallback_result(chain=None):
    return _simple_result(
        "unknown",
        0,
        0.1,
        ["analysis_error"],
        "We could not check this link properly, so please treat it with care.",
        chain or [],
    )


def _analyze_impl(url, context):
    raw = _coerce(url)
    text = raw.strip()
    safe_raw = _sanitize(raw)
    chain = [safe_raw] if safe_raw else []

    if not text:
        return _simple_result(
            "unknown",
            0,
            0.15,
            ["invalid_input"],
            "This is not a web address, so there is nothing to check.",
            chain,
        )

    scheme_match = _RE_SCHEME.match(text)
    scheme = scheme_match.group(1).lower() if scheme_match else ""

    if scheme and scheme not in ("http", "https"):
        if scheme in _BENIGN_NON_WEB_SCHEMES:
            return _simple_result(
                "benign",
                0,
                0.9,
                ["non_web_scheme"],
                "This is not a web link, so there is nothing to check.",
                chain,
            )
        return _simple_result(
            "unknown",
            0,
            0.35,
            ["non_web_scheme"],
            "This is not a normal web link. It does not start with http or https, so it cannot be checked safely.",
            chain,
        )

    if not scheme:
        if text.startswith("//"):
            text = "https:" + text
        elif _looks_like_bare_host(text):
            text = "https://" + text
        else:
            return _simple_result(
                "unknown",
                0,
                0.15,
                ["invalid_input"],
                "This is not a web address, so there is nothing to check.",
                chain,
            )

    parsed = _parse(text)
    if parsed is None or not parsed["host"] or parsed["scheme"] not in ("http", "https"):
        return _simple_result(
            "unknown",
            0,
            0.2,
            ["invalid_input"],
            "This is not a complete web address, so there is nothing to check.",
            chain,
        )

    result = _analyze_http(text, context, 0, ())
    if result is None:
        return _simple_result(
            "unknown",
            0,
            0.2,
            ["invalid_input"],
            "This is not a complete web address, so there is nothing to check.",
            chain,
        )

    final = _finalize(result, context)

    # context is advisory only: it may extend the chain, never override parsing.
    if isinstance(context, dict):
        outer = context.get("outer_url")
        if isinstance(outer, str) and outer.strip():
            seen_outer = _sanitize(outer)
            if seen_outer and seen_outer not in final["redirect_chain"]:
                final["redirect_chain"] = [seen_outer] + final["redirect_chain"]
    return final


def analyze(url, context=None):
    """Analyze one URL and return the frozen verdict contract.

    Pure and total: no I/O, no global mutation, and it never raises for any
    input.  ``context`` is optional and advisory (``host`` hints are never
    trusted over own parsing; ``flags`` may only corroborate a finding this
    module already made; ``outer_url`` may extend ``redirect_chain``).
    """
    try:
        return _analyze_impl(url, context)
    except Exception:
        return _fallback_result()


_SELFTEST_URLS = (
    "https://github.com/psf/requests",
    "https://www.wikipedia.org/",
    "http://paypa1.com/login",
    "http://accounts.google.com@evil.tld/",
    "http://192.168.1.1/verify",
    "http://45.33.32.156/wp-login.php",
    "https://bit.ly/3xK9pQr",
    "http://secure-paypal-login.top/account/verify",
    "http://malware.test/payload.exe",
    "https://example.com/blog/2024/notes",
)


def selftest():
    """Run a small representative sample.  Never raises."""
    out = []
    for candidate in _SELFTEST_URLS:
        try:
            verdict = analyze(candidate)
            out.append(
                {
                    "url": _sanitize(candidate),
                    "verdict": verdict["verdict"],
                    "risk_score": verdict["risk_score"],
                    "categories": list(verdict["categories"]),
                }
            )
        except Exception:
            out.append({"url": _sanitize(candidate), "verdict": "unknown", "risk_score": 0, "categories": ["analysis_error"]})
    return out
