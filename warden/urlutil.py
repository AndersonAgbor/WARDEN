"""URL extraction, canonicalization, and secret redaction.

This module is the security boundary between "text on the user's machine" and
"bytes sent to the analysis endpoint". It is deliberately pure: no I/O, no
network, no global mutation (SRS FR-NM-09).

SRS refs: FR-NM-01..FR-NM-09, PR-01..PR-07, AB-01, AB-04.
"""

from __future__ import annotations

import hashlib
import math
import re
import unicodedata
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

REDACTED = "REDACTED"

#: Parameter names whose *values* are stripped before transmission (SRS PR-01).
SENSITIVE_PARAMS: frozenset[str] = frozenset(
    {
        "token", "access_token", "id_token", "refresh_token", "auth",
        "authorization", "apikey", "api_key", "key", "secret", "client_secret",
        "password", "passwd", "pwd", "session", "sessionid", "sid", "sig",
        "signature", "x-amz-signature", "x-amz-credential", "x-amz-security-token",
        "samlresponse", "code", "otp", "magic", "reset", "invite",
        "unsubscribe", "confirm", "ticket", "assertion", "jwt", "bearer",
        "private_token", "csrf", "csrf_token", "nonce", "state",
    }
)

#: Tracking parameters removed entirely (SRS FR-NM-05).
TRACKING_PARAMS: frozenset[str] = frozenset(
    {
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
        "utm_id", "utm_name", "utm_reader", "utm_social", "utm_brand",
        "fbclid", "gclid", "gclsrc", "dclid", "msclkid", "mc_eid", "mc_cid",
        "igshid", "igshid", "yclid", "twclid", "ttclid", "wickedid",
        "_hsenc", "_hsmi", "vero_id", "oly_anon_id", "oly_enc_id",
        "mkt_tok", "trk", "trkCampaign", "sc_campaign", "sc_channel",
    }
)

#: Redirector parameter names whose value may be a nested URL (SRS FR-NM-06).
REDIRECT_PARAMS: frozenset[str] = frozenset(
    {"url", "u", "q", "redirect", "redirect_uri", "redirect_url", "target",
     "dest", "destination", "link", "next", "continue", "goto", "out", "r",
     "return", "return_url", "returnurl", "callback", "forward"}
)

#: Common TLDs used to disambiguate bare-domain matches from ordinary words.
COMMON_TLDS: frozenset[str] = frozenset(
    """com net org edu gov mil int io co dev app ai info biz me us uk de fr nl
    ru cn jp br au ca ch it es se no fi pl in xyz top site online shop store
    link click live news blog pro mobi name tv cc ws to ly gd sh so gg be at dk
    ie nz za mx ar cl kr sg hk tw th vn id ph my tr il sa ae eg ng ke gh pk bd
    lk np ua cz sk hu ro bg gr hr si rs lt lv ee is pt lu mt cy by kz uz az ge
    am md al mk ba tech cloud systems email tools works codes run page wiki
    network digital agency company solutions services consulting studio design
    media group team host space website world today life zone plus one art
    fun icu vip win bid loan download review stream gdn racing date faith
    party science cricket accountant men trade webcam country kim work rest
    mom porn sex adult xxx zip mov""".split()
)

#: Characters that must never reach a UI or a log (SRS AB-01).
_DANGEROUS_CHARS = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)

_SCRIPT_RANGES: tuple[tuple[str, tuple[tuple[int, int], ...]], ...] = (
    ("latin", ((0x0041, 0x024F), (0x1E00, 0x1EFF))),
    ("cyrillic", ((0x0400, 0x04FF), (0x0500, 0x052F))),
    ("greek", ((0x0370, 0x03FF), (0x1F00, 0x1FFF))),
    ("armenian", ((0x0530, 0x058F),)),
    ("hebrew", ((0x0590, 0x05FF),)),
    ("arabic", ((0x0600, 0x06FF),)),
    ("han", ((0x4E00, 0x9FFF),)),
)

_HEX_OR_B64 = re.compile(r"^[A-Za-z0-9_\-]{20,}$")
_JWT_LIKE = re.compile(r"^[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}$")

# --------------------------------------------------------------------------- #
# Extraction
# --------------------------------------------------------------------------- #

_SCHEME_URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"'`{}|\\^\[\]]{3,}")
_WWW_URL = re.compile(
    r"(?i)\bwww\.[a-z0-9][a-z0-9\-.]{1,250}\.[a-z]{2,24}(?::\d{1,5})?"
    r"(?:/[^\s<>\"'`{}|\\^\[\]]*)?"
)
_BARE_URL = re.compile(
    r"(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}"
    r"(?::\d{1,5})?(?:/[^\s<>\"'`{}|\\^\[\]]*)?"
)


def _strip_dangerous(text: str) -> str:
    return _DANGEROUS_CHARS.sub("", text)


def _trim_trailing(url: str) -> str:
    """Remove trailing punctuation that is prose, not URL."""
    while url and url[-1] in ".,;:!?'\">*_":
        url = url[:-1]
    for open_c, close_c in (("(", ")"), ("[", "]"), ("{", "}")):
        while url.endswith(close_c) and url.count(close_c) > url.count(open_c):
            url = url[:-1]
    return url


#: TLDs that are *also* common source-file extensions. `.py` (Paraguay) and
#: `.rs` (Serbia) are real ccTLDs, so ``setup.py`` and ``main.rs`` parse as
#: hostnames. Treating them as links ships filenames off the machine and wastes
#: endpoint requests, so these require corroborating structure.
FILE_EXT_TLDS: frozenset[str] = frozenset({"py", "rs", "sh", "pl", "md"})


def _plausible_bare(candidate: str) -> bool:
    """Decide whether a bare match is a domain rather than a filename."""
    core = candidate.split("/", 1)[0]
    core = re.sub(r":\d+$", "", core)
    labels = core.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1].lower()

    has_path = "/" in candidate
    has_port = bool(re.search(r":\d+$", candidate.split("/", 1)[0]))
    has_userinfo = "@" in core

    # A known, unambiguous TLD is enough on its own.
    if tld in COMMON_TLDS and tld not in FILE_EXT_TLDS:
        return True
    # Otherwise require structural evidence that this really is a URL.
    return has_path or has_port or has_userinfo


def extract_urls(text: str | None) -> list[str]:
    """Return distinct, order-preserving URL candidates found in *text*.

    Tolerates scheme-less URLs such as ``example.com/path`` (SRS FR-NM-01).
    """
    if not text or not isinstance(text, str):
        return []
    text = _strip_dangerous(text)
    if len(text) > 5_000_000:  # bound pathological input
        text = text[:5_000_000]

    spans: list[tuple[int, int, str]] = []
    for pattern, bare in ((_SCHEME_URL, False), (_WWW_URL, False), (_BARE_URL, True)):
        for m in pattern.finditer(text):
            raw = _trim_trailing(m.group(0))
            if len(raw) < 4:
                continue
            if bare and not _plausible_bare(raw):
                continue
            spans.append((m.start(), m.start() + len(raw), raw))

    # Prefer earlier, longer matches; drop overlaps.
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    out: list[str] = []
    seen: set[str] = set()
    last_end = -1
    for start, end, raw in spans:
        if start < last_end:
            continue
        last_end = end
        key = raw.lower().rstrip("/")
        if key not in seen:
            seen.add(key)
            out.append(raw)
    return out


# --------------------------------------------------------------------------- #
# Parsing helpers
# --------------------------------------------------------------------------- #
def _split(url: str):
    """urlsplit that never raises (invalid IPv6 / port raise ValueError)."""
    try:
        return urlsplit(url)
    except ValueError:
        return None


def host_of(url: str | None) -> str:
    if not url:
        return ""
    parts = _split(url if "://" in url else "http://" + url)
    if parts is None:
        return ""
    return (parts.hostname or "").lower().rstrip(".")


def registrable_domain(host: str | None) -> str:
    """Best-effort eTLD+1 without a full Public Suffix List."""
    if not host:
        return ""
    host = host.lower().rstrip(".")
    if not host or _is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    two_part = {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "co.jp", "or.jp", "ne.jp",
        "com.au", "net.au", "org.au", "co.nz", "co.za", "com.br", "com.mx",
        "co.in", "co.kr", "com.cn", "com.hk", "com.sg", "com.tw", "com.tr",
        "co.il", "com.ar", "com.co", "com.pe", "com.ng", "co.ke",
    }
    if ".".join(labels[-2:]) in two_part and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_ip(host: str) -> bool:
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return True
    return ":" in host


def is_http_url(url: str | None) -> bool:
    """True only for http/https. Everything else is out of scope (FR-NM-02)."""
    if not url or not isinstance(url, str):
        return False
    parts = _split(url)
    if parts is None or not parts.scheme:
        return False
    return parts.scheme.lower() in ("http", "https")


def has_non_ascii_host(url: str | None) -> bool:
    host = host_of(url)
    return any(ord(ch) > 127 for ch in host)


def scripts_in(host: str | None) -> set[str]:
    found: set[str] = set()
    for ch in host or "":
        cp = ord(ch)
        for name, ranges in _SCRIPT_RANGES:
            if any(lo <= cp <= hi for lo, hi in ranges):
                found.add(name)
                break
    return found


# --------------------------------------------------------------------------- #
# Canonicalization
# --------------------------------------------------------------------------- #
def canonicalize(url: str | None) -> str:
    """Return a stable canonical form, or "" if the input is unusable.

    Lowercases scheme/host, drops the fragment, strips default ports, and
    punycode-encodes the host (SRS FR-NM-03, FR-NM-04).
    """
    if not url or not isinstance(url, str):
        return ""
    url = _strip_dangerous(url).strip()
    if not url:
        return ""
    if not re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", url):
        url = "http://" + url
    parts = _split(url)
    if parts is None:
        return ""

    scheme = (parts.scheme or "http").lower()
    raw_netloc = parts.netloc
    userinfo = ""
    if "@" in raw_netloc:
        userinfo = raw_netloc.rsplit("@", 1)[0] + "@"

    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        return ""

    if not _is_ip(host):
        try:
            host = host.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            pass  # keep the Unicode form; the analyzer flags it

    try:
        port = parts.port
    except ValueError:
        port = None
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = userinfo + host + (f":{port}" if port and not default_port else "")

    path = parts.path or ""
    # Re-encode stray spaces and control bytes that survived parsing.
    if any(ch in path for ch in " \t\n\r"):
        path = quote(path, safe="/:@!$&'()*+,;=~-._")

    return urlunsplit((scheme, netloc, path, parts.query, ""))


def short_display(url: str | None, limit: int = 72) -> str:
    """Safe, human-readable rendering with dangerous characters removed."""
    if not url:
        return ""
    clean = _strip_dangerous(url)
    clean = unicodedata.normalize("NFC", clean)
    if len(clean) <= limit:
        return clean
    head = int(limit * 0.6)
    tail = limit - head - 1
    return f"{clean[:head]}…{clean[-tail:]}"


# --------------------------------------------------------------------------- #
# Redirector unwrapping
# --------------------------------------------------------------------------- #
def unwrap_redirector(url: str) -> str | None:
    """If a query parameter holds a nested http(s) URL, return it (FR-NM-06)."""
    parts = _split(url)
    if parts is None or not parts.query:
        return None
    try:
        pairs = parse_qsl(parts.query, keep_blank_values=True)
    except ValueError:
        return None
    best: str | None = None
    for name, value in pairs:
        if name.lower() not in REDIRECT_PARAMS:
            continue
        candidate = value.strip()
        if not candidate:
            continue
        if candidate.lower().startswith(("http://", "https://")):
            best = candidate
            break
        if "." in candidate and "/" not in candidate.split("?")[0][:1]:
            if re.match(r"(?i)^[a-z0-9][a-z0-9\-.]*\.[a-z]{2,24}", candidate):
                best = "http://" + candidate
                break
    if best:
        canon = canonicalize(best)
        return canon or None
    return None


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #
def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _looks_secret(value: str) -> bool:
    """Heuristic for a value that is a capability token even if the name is unknown."""
    if len(value) < 20:
        return False
    if _JWT_LIKE.match(value):
        return True
    return bool(_HEX_OR_B64.match(value)) and _entropy(value) > 3.5


def redact(
    url: str | None,
    extra_sensitive: tuple[str, ...] | list[str] = (),
    extra_tracking: tuple[str, ...] | list[str] = (),
    strip_tracking: bool = True,
    redact_paths: bool = True,
) -> tuple[str, list[str], bool]:
    """Return ``(redacted_url, stripped_param_names, applied)``.

    Never returns the secret value in the second element — names only (SRS PR-02).
    """
    if not url or not isinstance(url, str):
        return "", [], False
    parts = _split(url)
    if parts is None:
        return url, [], False

    sensitive = SENSITIVE_PARAMS | {p.lower() for p in extra_sensitive}
    tracking = TRACKING_PARAMS | {p.lower() for p in extra_tracking}

    stripped: list[str] = []
    applied = False
    new_query = parts.query

    if parts.query:
        try:
            pairs = parse_qsl(parts.query, keep_blank_values=True)
        except ValueError:
            pairs = []
        kept: list[tuple[str, str]] = []
        for name, value in pairs:
            lname = name.lower()
            if lname in sensitive or _looks_secret(value):
                kept.append((name, REDACTED))
                stripped.append(name)
                applied = True
            elif strip_tracking and lname in tracking:
                stripped.append(name)
                applied = True
                continue
            else:
                kept.append((name, value))
        new_query = urlencode(kept, doseq=True)

    new_path = parts.path
    if redact_paths and parts.path:
        segments = parts.path.split("/")
        changed = False
        for i, seg in enumerate(segments):
            if seg and _HEX_OR_B64.match(seg) and _entropy(seg) > 3.5:
                segments[i] = REDACTED
                stripped.append(f"<path-segment:{i}>")
                changed = True
        if changed:
            new_path = "/".join(segments)
            applied = True

    if not applied:
        return url, [], False

    rebuilt = urlunsplit(
        (parts.scheme, parts.netloc, new_path, new_query, parts.fragment)
    )
    return rebuilt, sorted(set(stripped)), True


# --------------------------------------------------------------------------- #
# Flags & hashing
# --------------------------------------------------------------------------- #
def flags_for(url: str, scheme_omitted: bool = False) -> list[str]:
    """Classification flags transmitted alongside the URL (SRS §5.4.2)."""
    flags: list[str] = []
    host = host_of(url)
    if not host:
        return ["truncated"]
    scripts = scripts_in(host)
    if len(scripts) > 1:
        flags.append("mixed_script_host")
    if "xn--" in host:
        flags.append("punycode_host")
    if scheme_omitted:
        flags.append("scheme_omitted")
    if _DANGEROUS_CHARS.search(url):
        flags.append("control_chars")
    if len(url) > 8192:
        flags.append("truncated")
    return flags


def url_hash(canonical_url: str, salt: str = "") -> str:
    """Stable content key used for dedup, cache, and idempotency."""
    data = (salt + canonical_url).encode("utf-8", "surrogatepass")
    return hashlib.sha256(data).hexdigest()


def apply_hash_only(url: str, salt: str) -> dict:
    """Payload for hash-only mode: the URL itself never leaves the machine (PR-04)."""
    return {
        "url_hashed": url_hash(url, salt),
        "host": host_of(url),
    }
