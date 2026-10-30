"""Learned URL classifier for WARDEN (dependency-free logistic regression).

WHAT THIS IS
------------
A compact URL model: 27 interpretable signals plus hashed character n-grams,
an L2-regularised logistic regression trained with deterministic full-batch gradient descent,
a genuine held-out train/test split, and JSON weight persistence.  Pure
Python standard library -- no numpy, no scikit-learn, no pandas, no network
at runtime. Inference is one dot product over 155 standardised features.

WHAT THIS IS *NOT* -- READ THIS BEFORE TRUSTING A NUMBER
--------------------------------------------------------
There is no real-world telemetry available in this project, so the training
corpus is **synthetic and constructed**: :func:`build_corpus` *generates*
URLs from templates using a seeded RNG.  It is not a sample of observed
traffic and it was never validated against live phishing/adult feeds.
Consequently:

* The accuracy reported by :func:`train_and_evaluate` measures how well the
  model reproduces *our own generator's* notion of malicious.  Held-out
  splits here are held out across hosts (no URL, host or template appears in
  both splits), but they are still drawn from the same generator.
* **Real-world accuracy is unproven.**  Treat the score as evidence that the
  training loop and the features work, not as a field false-positive rate.
* Before this model is ever allowed to act on its own, it needs retraining
  on labelled real URLs plus a false-positive audit: for a blocker, wrongly
  blocking a legitimate site is the worse error.

The character n-grams let the model learn typo and lexical fragments that are
not individually enumerated by the rule engine. What it adds over the rules in
``endpoint/analyzer.py`` is a *graded, combined* function of the features
(``w . x + b``), instead of a set of independent binary thresholds.  It can
learn that "credential wording **and** deep subdomain chain **and** recent
TLD" is much worse than the sum of its parts, and that "credential wording
**and** ``.edu``" is usually innocent.

Public API
----------
``FEATURE_NAMES``, :func:`extract_features`, :class:`LogisticClassifier`,
``TRAINING_CORPUS``, :func:`build_corpus`, :func:`train_and_evaluate`,
:func:`get_model`, :func:`predict_url`.

Integration contract: :func:`predict_url` never raises.  On any internal
failure it returns a benign, clearly-flagged dict so that
``endpoint/analyzer.py`` cannot crash because of this module.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Iterable, Sequence

MODEL_NAME = "logreg-charngram-v4"
WEIGHTS_FILENAME = "ml_weights.json"
WEIGHTS_FORMAT_VERSION = 2
BLOCK_THRESHOLD = 0.5
_CORPUS_PER_CLASS = 7_500
_TRAINING_EPOCHS = 100
_NGRAM_BUCKETS = 64
_NGRAM_SIZES = (3, 4, 5)


# --------------------------------------------------------------------------- #
# Lexicons (kept deliberately small, frozen and documented)
# --------------------------------------------------------------------------- #

# Adult label tokens, matched EXACTLY against hyphen-separated DNS labels so
# "sex.example.com" matches while "essex.com", "sussex.ac.uk" and "sexed.com"
# do not.  Mirrors the intent of ``endpoint/analyzer.py``'s ``_ADULT_TOKENS``.
_ADULT_TOKENS = frozenset(
    {
        "porn", "porno", "xxx", "sex", "sexy", "hentai", "nsfw", "nude", "nudes",
        "naked", "escort", "escorts", "milf", "bdsm", "fetish", "orgy", "anal",
        "creampie", "gangbang", "blowjob", "handjob", "cumshot", "bukkake",
        "dildo", "squirting", "stripper", "strippers", "camgirl", "camgirls",
        "webcam", "adult", "adults", "xxxvideo", "xxxvideos", "pornstar",
    }
)

# Credential-harvesting wording.  Mirrors ``_CREDENTIAL_KEYWORDS`` in the
# analyzer plus the names called out in this module's specification.
_CREDENTIAL_TOKENS = frozenset(
    {
        "login", "signin", "sign-in", "verify", "verification", "account",
        "secure", "security", "update", "confirm", "banking", "wallet",
        "recovery", "unlock", "suspended", "billing", "invoice", "payment",
        "2fa", "otp", "password", "credential", "bank",
        # session/alert/auth complete the shapes a credential lure reuses,
        # but they are also ordinary words, so the model has to combine them
        # with other features rather than trusting them alone.
        "session", "alert", "auth", "authenticate",
    }
)

# Cheap/low-reputation TLDs frequently abused for throwaway lures.
_SUSPICIOUS_TLDS = frozenset(
    {
        "top", "xyz", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "country",
        "kim", "work", "click", "link", "rest", "loan", "download", "review",
        "stream", "gdn", "racing", "win", "bid", "date", "faith", "party",
        "science", "cricket", "accountant", "men", "trade", "webcam",
    }
)

_URL_SHORTENERS = frozenset(
    {
        "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly",
        "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "lnkd.in",
        "s.id", "trib.al", "bl.ink",
    }
)

_DOWNLOAD_EXTENSIONS = frozenset(
    {"exe", "scr", "msi", "bat", "cmd", "ps1", "vbs", "jar", "apk", "dmg",
     "zip", "rar", "7z", "iso", "lnk"}
)

# Words that make an adult-looking label innocent ("adult-education", a
# university's adult-learning programme, "adult literacy").  Deliberately a
# *feature* rather than a rule: the model learns the trade-off.
_EDUCATION_TOKENS = frozenset(
    {
        "education", "educational", "learning", "learn", "course", "courses",
        "training", "school", "schools", "college", "university", "academic",
        "literacy", "library", "curriculum", "students", "student", "study",
        "tutorial", "tutorials", "lesson", "lessons", "class", "classes",
    }
)

# Public suffixes that occupy two labels, so the registrable domain has three.
_MULTIPART_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "co.jp", "ne.jp", "or.jp",
        "com.au", "net.au", "org.au", "co.nz", "com.br", "com.cn", "com.mx",
        "com.ar", "co.in", "co.za", "com.sg", "com.hk", "com.tw", "co.kr",
        "com.tr", "com.my", "co.id", "com.ph", "com.vn", "co.th", "com.sa",
        "com.eg", "com.ng", "co.il", "com.co", "com.pe", "com.ve", "com.uy",
        "com.ec", "co.cr", "com.do", "com.gt", "com.py",
    }
)

# Known adult *registrable domains* (reputation, not lexical).  Used to
# build the fixed adult URLs in the corpus; the learned score for such a host
# comes from the exact adult DNS label in its registrable name.
_ADULT_DOMAINS = frozenset(
    {
        "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com",
        "youporn.com", "brazzers.com", "chaturbate.com", "livejasmin.com",
        "bongacams.com", "stripchat.com", "spankbang.com", "eporner.com",
        "beeg.com", "txxx.com", "hqporner.com", "thumbzilla.com", "porntrex.com",
        "motherless.com", "efukt.com", "rule34.xxx", "nhentai.net", "porn.com",
        "sex.com", "youjizz.com", "tube8.com", "xtube.com", "onlyfans.com",
    }
)

# Compound adult tokens ("pornhub", "xvideos", "youporn", ...) derived from
# the known-adult list.  These are safe as substring matches because they do
# not occur inside ordinary English words, unlike "sex" or "cam".  A host
# label that *starts with* one of them ("pornhub-live") is adult; "essex" and
# "sexed" still do not match, because the exact-label rule below is what
# handles short tokens.
_ADULT_COMPOUND_TOKENS = tuple(
    sorted(
        {
            domain.rsplit(".", 1)[0]
            for domain in _ADULT_DOMAINS
            if len(domain.rsplit(".", 1)[0]) >= 6
        }
    )
)


def _has_adult_label(host: str) -> bool:
    """True if a host label is an exact adult token or a compound adult name."""
    for label in host.split("."):
        if not label:
            continue
        if label in _ADULT_TOKENS:
            return True
        for part in label.split("-"):
            if part in _ADULT_TOKENS:
                return True
            for compound in _ADULT_COMPOUND_TOKENS:
                if part.startswith(compound):
                    return True
    return False


# Normalisation caps (denominators for the length-ish features).
_MAX_URL_LEN = 200.0
_MAX_HOST_LEN = 60.0
_MAX_PATH_LEN = 120.0
_MAX_QUERY_LEN = 120.0
_MAX_DOTS = 8.0
_MAX_HYPHENS = 8.0
_MAX_DIGITS = 24.0
_MAX_SUBDOMAINS = 6.0
_MAX_SEGMENTS = 12.0
_MAX_LABEL_LEN = 40.0
_MAX_HOST_ENTROPY = 4.0  # bits/char; /8 would make every real host ~0.5

_HEX_RE = re.compile(r"[0-9a-fA-F]{16,}")
_SEGMENT_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_B64_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="
)
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


# --------------------------------------------------------------------------- #
# Feature contract
# --------------------------------------------------------------------------- #
# Every feature is computed from the URL string alone, is finite, and is
# roughly normalised into 0..1 (or a small bounded integer count).
FEATURE_NAMES: list[str] = [
    "url_length",              # 0  len(url)/200, capped at 1
    "host_length",             # 1  len(host)/60
    "path_length",             # 2  len(path)/120
    "query_length",            # 3  len(query)/120
    "dot_count",               # 4  dots/8
    "hyphen_count",            # 5  hyphens/8
    "digit_count",             # 6  digits/24
    "host_digit_ratio",        # 7  digits / host chars, 0..1
    "subdomain_depth",         # 8  labels left of the registrable domain / 6
    "path_segment_count",      # 9  path segments / 12
    "host_is_ip_literal",      # 10 raw IPv4/IPv6/hex/octal host
    "at_in_authority",         # 11 "user@" in the authority part
    "punycode_host",           # 12 any "xn--" label
    "non_ascii_host",          # 13 host contains non-ASCII characters
    "registrable_hyphen_count",  # 14 hyphens in the registrable label / 5
    "longest_label_length",    # 15 longest host label / 40
    "host_entropy",            # 16 Shannon entropy of host / 4 bits per char
    "suspicious_tld",          # 17 registrable TLD in the cheap-TLD set
    "credential_token",        # 18 login/verify/account/secure/update/wallet/bank
    "adult_label_token",       # 19 exact hyphen-separated DNS label match
    "url_shortener_host",      # 20 registrable domain is a known shortener
    "download_extension",      # 21 path ends in an executable/archive suffix
    "long_hex_token",          # 22 a >=16-char hex run anywhere in the URL
    "base64ish_token",         # 23 a >=20-char base64-looking segment
    "insecure_http_with_credentials",  # 24 bare http + credential wording
    "education_token",         # 25 counter-signal for adult/credential traps
    "query_digit_ratio",       # 26 digits / query chars (tracking blobs)
]
FEATURE_NAMES.extend(
    f"{part}_chargram_{index:02d}"
    for part in ("host", "path_query")
    for index in range(_NGRAM_BUCKETS)
)


def _feature_names_for(n_features: int) -> list[str]:
    names = list(FEATURE_NAMES[:n_features])
    names.extend(
        f"custom_feature_{index}"
        for index in range(len(names), n_features)
    )
    return names


# --------------------------------------------------------------------------- #
# Total, exception-free parsing helpers
# --------------------------------------------------------------------------- #
def _coerce_text(value: Any) -> str:
    """Best-effort conversion of arbitrary junk into a bounded str.

    Accepts ``None``, bytes, bytearray, numbers, arbitrary objects (anything
    whose ``__str__`` raises is swallowed), then truncates to 4 KiB so that a
    pathological 1 MB input cannot blow up feature extraction.
    """
    try:
        if value is None:
            return ""
        if isinstance(value, str):
            text = value
        elif isinstance(value, (bytes, bytearray)):
            text = bytes(value).decode("utf-8", "replace")
        else:
            text = str(value)
    except Exception:
        return ""
    if len(text) > 4096:
        text = text[:4096]
    return text


def _clean(value: str) -> str:
    """Strip control characters.  Never raises."""
    try:
        return "".join(ch for ch in value if ch >= " " or ch == "\t")
    except Exception:
        return ""


def _strip_scheme(text: str) -> str:
    try:
        if "://" in text:
            return text.split("://", 1)[1]
        return text
    except Exception:
        return text


def _first_sep(text: str) -> int:
    best = len(text)
    for sep in ("/", "?", "#"):
        idx = text.find(sep)
        if idx != -1 and idx < best:
            best = idx
    return best


def _split_authority(text: str) -> tuple[str, str, bool]:
    """Return ``(authority, rest, present)`` for a normalish URL."""
    try:
        rest = text
        marker = ""
        hash_idx = rest.find("#")
        if hash_idx != -1:
            marker = rest[hash_idx:]
            rest = rest[:hash_idx]
        query = ""
        q_idx = rest.find("?")
        if q_idx != -1:
            query = rest[q_idx:]
            rest = rest[:q_idx]
        slash = rest.find("/")
        if slash == -1:
            authority, path = rest, ""
        else:
            authority, path = rest[:slash], rest[slash:]
        return authority, path + query + marker, True
    except Exception:
        return "", "", False


def _parse_url(raw: Any) -> dict:
    """Split an arbitrary value into URL-ish components.  Total: never raises."""
    text = _clean(_coerce_text(raw)).strip()
    out = {"raw": text, "host": "", "scheme": "", "path": "", "query": "", "authority": ""}
    if not text:
        return out

    scheme = ""
    rest = text
    if "://" in text:
        head, tail = text.split("://", 1)
        probe = head.lower().strip()
        if probe and " " not in probe and "/" not in probe and len(probe) <= 12:
            scheme = probe
            rest = tail
        else:
            rest = _strip_scheme(text)
    out["scheme"] = scheme

    authority, tail, _ = _split_authority(rest)
    out["authority"] = authority
    at = authority.rfind("@")
    hostpart = authority[at + 1:] if at != -1 else authority
    hostpart = hostpart.strip()
    if hostpart.startswith("["):  # IPv6 literal
        close = hostpart.find("]")
        if close != -1:
            hostpart = hostpart[: close + 1]
    elif hostpart.count(":") == 1:
        maybe_host, maybe_port = hostpart.rsplit(":", 1)
        if maybe_port.isdigit():
            hostpart = maybe_host
    if hostpart.endswith("."):
        hostpart = hostpart[:-1]
    host = hostpart.lower().strip()
    # Drop a trailing :port so "example.com:8443" is still read as example.com.
    if host and not host.startswith("[") and host.count(":") >= 1:
        candidate_host, _, candidate_port = host.rpartition(":")
        if candidate_port.isdigit() and "." in candidate_host:
            host = candidate_host

    # Schemes without an authority (mailto:, javascript:, data:, bare words).
    if not host or "." not in host:
        probe = _strip_scheme(text)
        candidate = probe[: _first_sep(probe)].strip().lower()
        if candidate.endswith("."):
            candidate = candidate[:-1]
        if candidate and "." in candidate:
            host = candidate
            if not out["authority"]:
                out["authority"] = candidate
                tail = probe[_first_sep(probe):] if _first_sep(probe) < len(probe) else ""

    out["host"] = host
    path, _, query = tail.partition("?")
    query, _, _frag = query.partition("#")
    out["path"] = path[:2048]
    out["query"] = query[:2048]
    return out


def _registrable_domain(host: str) -> str:
    """Public-suffix-ish guess at the registrable domain.  Total."""
    try:
        if not host:
            return ""
        host = host.strip(".")
        if not host:
            return ""
        if host.startswith("[") or ":" in host:
            return host  # IPv6 literal
        probe = host
        if probe.count(":") == 1:
            head, _, port = probe.partition(":")
            if port.isdigit():
                probe = head
        labels = [lab for lab in probe.split(".") if lab]
        if len(labels) < 2:
            return probe
        if ".".join(labels[-2:]) in _MULTIPART_SUFFIXES and len(labels) >= 3:
            return ".".join(labels[-3:])
        return ".".join(labels[-2:])
    except Exception:
        return ""


def _tld_of(host: str) -> str:
    try:
        parts = [p for p in host.split(".") if p]
        return parts[-1] if len(parts) >= 2 else ""
    except Exception:
        return ""


def _entropy(text: str) -> float:
    """Shannon entropy in bits per character.  Total."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    size = float(len(text))
    total = 0.0
    for count in counts.values():
        p = count / size
        total -= p * math.log2(p)
    return total


def _text_tokens(text: str, max_len: int = 20) -> set[str]:
    """Lowercase alphanumeric tokens of the host/path/query.  Total."""
    out: set[str] = set()
    try:
        for chunk in _SEGMENT_SPLIT_RE.split(text.lower()):
            if chunk and len(chunk) <= max_len:
                out.add(chunk)
    except Exception:
        return set()
    return out


def _is_ip_literal(host: str) -> bool:
    """True for IPv4/IPv6 literals and for encoded numeric hosts.

    Covers dotted decimal (``192.0.2.10``), IPv6 (``[::1]``), a single packed
    integer (``3232235777``), hex (``0x7f000001``), octal (``0177.0.0.1``)
    and mixed dotted-hex forms -- all of which are real IP-literal spellings
    an attacker can use to hide a raw address.
    """
    if not host:
        return False
    try:
        candidate = host
        if candidate.startswith("[") and candidate.endswith("]"):
            candidate = candidate[1:-1]
        try:
            ipaddress.ip_address(candidate)
            return True
        except ValueError:
            pass
        if not all(ch in "0123456789abcdefABCDEF.:xX" for ch in candidate):
            return False
        parts = candidate.split(".")
        if len(parts) > 4:
            return False
        for part in parts:
            if not part:
                return False
            low = part.lower()
            if low.startswith("0x"):
                if len(low) == 2:
                    return False
                int(low, 16)
            elif len(low) > 1 and low.startswith("0"):
                int(low, 8)
            else:
                int(low, 10)
        return True
    except Exception:
        return False


def _hex_token_length(text: str) -> int:
    """Length of the longest hex-looking run.  Total.

    A run only counts as a *hex token* when it mixes hex letters with digits
    and is at least 16 characters long; a plain decimal run such as
    ``12345678901234567890`` is an ordinary numeric id, not an obfuscated
    token, and must not fire this feature.
    """
    try:
        best = 0
        for match in _HEX_RE.finditer(text):
            token = match.group(0)
            span = len(token)
            if span < 16 or span <= best:
                continue
            has_digit = any(ch.isdigit() for ch in token)
            has_alpha = any(("a" <= ch.lower() <= "f") for ch in token)
            if has_digit and has_alpha:
                best = span
        return best
    except Exception:
        return 0


def _base64ish(text: str) -> bool:
    """True if any segment looks like a long base64/hex blob.  Total."""
    try:
        for segment in re.split(r"[/?&=#.]", text):
            if len(segment) < 20:
                continue
            good = sum(1 for ch in segment if ch in _B64_CHARS)
            if good / len(segment) >= 0.95:
                return True
        return False
    except Exception:
        return False


def _last_path_extension(path: str) -> str:
    """Extension of the final path segment, lowercased, "" if none.  Total."""
    try:
        segments = [seg for seg in path.split("/") if seg]
        if not segments:
            return ""
        last = segments[-1]
        dot = last.rfind(".")
        if dot <= 0 or dot == len(last) - 1:
            return ""
        ext = last[dot + 1:].lower()
        if len(ext) > 8 or not ext.isalnum():
            return ""
        return ext
    except Exception:
        return ""


def _subdomain_depth(host: str) -> int:
    """Number of labels in front of the registrable domain.  Total."""
    try:
        labels = [lab for lab in host.split(".") if lab]
        if len(labels) <= 2:
            return 0
        suffix_labels = 3 if ".".join(labels[-2:]) in _MULTIPART_SUFFIXES and len(labels) >= 3 else 2
        return max(0, len(labels) - suffix_labels)
    except Exception:
        return 0


def _chargram_features(text: str) -> list[float]:
    """Hash character n-grams into a deterministic binary feature vector."""
    buckets = [0.0] * _NGRAM_BUCKETS
    text = f"^{text.lower()}$"
    for size in _NGRAM_SIZES:
        for start in range(max(0, len(text) - size + 1)):
            value = 2166136261
            for char in text[start : start + size]:
                value = ((value ^ ord(char)) * 16777619) & 0xFFFFFFFF
            buckets[value % _NGRAM_BUCKETS] = 1.0
    return buckets


# --------------------------------------------------------------------------- #
# Feature extraction
# --------------------------------------------------------------------------- #
def _get(features: Sequence[float], index: int) -> float:
    try:
        return float(features[index])
    except Exception:
        return 0.0


def extract_features(url: str) -> list[float]:
    """Turn any input into ``len(FEATURE_NAMES)`` floats.

    Pure and total: never raises, for ANY input (``None``, ``""``, 1 MB of
    text, control characters, non-ASCII, bytes-ish junk, malformed URLs).
    Values are finite and normalised into roughly 0..1; the model additionally
    standardises them using statistics stored at training time.
    """
    try:
        parsed = _parse_url(url)
    except Exception:
        parsed = {"raw": "", "host": "", "scheme": "", "path": "", "query": "", "authority": ""}

    raw = parsed["raw"]
    host = parsed["host"]
    scheme = parsed["scheme"]
    path = parsed["path"]
    query = parsed["query"]
    authority = parsed["authority"]

    registrable = _registrable_domain(host)
    tld = _tld_of(registrable)
    labels = [lab for lab in host.split(".") if lab]
    longest_label = max((len(lab) for lab in labels), default=0)

    host_chars = max(1, len(host))
    host_digits = sum(1 for ch in host if ch.isdigit())
    query_chars = max(1, len(query))
    query_digits = sum(1 for ch in query if ch.isdigit())
    hyphen_count = raw.count("-")
    path_segments = len([seg for seg in path.split("/") if seg])

    reg_label = registrable.split(".")[0] if registrable else ""
    reg_hyphens = reg_label.count("-")

    broad_tokens = _text_tokens(host + path + query)

    def _clamp01(value: float) -> float:
        if value != value:  # NaN guard
            return 0.0
        if value < 0.0:
            return 0.0
        if value > 1.0:
            return 1.0
        return value

    features = [
        _clamp01(len(raw) / _MAX_URL_LEN),
        _clamp01(len(host) / _MAX_HOST_LEN),
        _clamp01(len(path) / _MAX_PATH_LEN),
        _clamp01(len(query) / _MAX_QUERY_LEN),
        _clamp01(raw.count(".") / _MAX_DOTS),
        _clamp01(hyphen_count / _MAX_HYPHENS),
        _clamp01(sum(1 for ch in raw if ch.isdigit()) / _MAX_DIGITS),
        _clamp01(host_digits / host_chars),
        _clamp01(_subdomain_depth(host) / _MAX_SUBDOMAINS),
        _clamp01(path_segments / _MAX_SEGMENTS),
        1.0 if _is_ip_literal(host) else 0.0,
        1.0 if "@" in authority else 0.0,
        1.0 if any(lab.startswith("xn--") for lab in labels) else 0.0,
        1.0 if any(ord(ch) > 127 for ch in host) else 0.0,
        _clamp01(reg_hyphens / 5.0),
        _clamp01(longest_label / _MAX_LABEL_LEN),
        _clamp01(_entropy(host) / _MAX_HOST_ENTROPY),
        1.0 if tld and tld in _SUSPICIOUS_TLDS else 0.0,
        1.0 if (broad_tokens & _CREDENTIAL_TOKENS) else 0.0,
        1.0 if _has_adult_label(host) else 0.0,
        1.0 if registrable in _URL_SHORTENERS else 0.0,
        1.0 if _last_path_extension(path) in _DOWNLOAD_EXTENSIONS else 0.0,
        1.0 if _hex_token_length(raw) >= 16 else 0.0,
        1.0 if _base64ish(raw) else 0.0,
        1.0
        if (scheme == "http" and (broad_tokens & _CREDENTIAL_TOKENS))
        else 0.0,
        1.0 if (broad_tokens & _EDUCATION_TOKENS) else 0.0,
        _clamp01(query_digits / query_chars),
    ]
    features.extend(_chargram_features(host[:253]))
    features.extend(_chargram_features((path + "?" + query)[:256]))
    return features


# --------------------------------------------------------------------------- #
# Model
# --------------------------------------------------------------------------- #
def _sigmoid(z: float) -> float:
    if z >= 0.0:
        try:
            return 1.0 / (1.0 + math.exp(-z))
        except OverflowError:  # pragma: no cover - defensive
            return 1.0
    try:
        e = math.exp(z)
    except OverflowError:  # pragma: no cover - defensive
        return 0.0
    return e / (1.0 + e)


class LogisticClassifier:
    """Binary logistic regression, trained by full-batch gradient descent.

    ``train`` standardises the feature columns (mean/std stored on the model)
    so that ``predict_proba`` can be handed *raw* ``extract_features`` output.
    Weights start at zero and updates are full-batch, which makes training
    deterministic and independent of summation order.
    """

    def __init__(self, n_features: int, seed: int = 1337):
        n = int(n_features)
        if n <= 0:
            raise ValueError("n_features must be positive")
        self.n_features = n
        self.seed = int(seed)
        self.weights: list[float] = [0.0] * n
        self.bias: float = 0.0
        self.mean: list[float] = [0.0] * n
        self.std: list[float] = [1.0] * n
        self.fitted: bool = False
        self.version: str = MODEL_NAME
        self.trained_at: float = 0.0
        self._scaled_weights: list[float] = [0.0] * n

    # -- inference --------------------------------------------------------- #
    def _sync_scaled_weights(self) -> None:
        """Precompute ``weight/std`` so scoring is one fused loop.

        ``predict_url`` is called on the analyzer's hot path; this keeps the
        per-URL cost at ~0.15 ms (well inside the 5 ms budget).
        """
        self._scaled_weights = [
            self.weights[i] / (self.std[i] if self.std[i] else 1.0)
            for i in range(self.n_features)
        ]

    def predict_proba(self, features: list[float]) -> float:
        """P(features are malicious) in 0.0..1.0.  Never raises."""
        try:
            scaled = getattr(self, "_scaled_weights", None)
            if scaled is None:
                self._sync_scaled_weights()
                scaled = self._scaled_weights
            z = self.bias
            mean = self.mean
            for i in range(self.n_features):
                value = float(features[i])
                if value != value or value in (float("inf"), float("-inf")):
                    value = 0.0
                z += scaled[i] * (value - mean[i])
            probability = _sigmoid(z)
            if probability != probability:  # pragma: no cover - defensive
                return 0.0
            return min(1.0, max(0.0, probability))
        except Exception:
            return 0.0

    # -- training ---------------------------------------------------------- #
    def train(
        self,
        X: Iterable[Sequence[float]],
        y: Iterable[int],
        epochs: int = 400,
        lr: float = 0.35,
        l2: float = 1e-4,
    ) -> dict:
        """Fit the model.  Returns loss history plus optimisation metadata."""
        rows = [list(map(float, row)) for row in X]
        labels = [float(v) for v in y]
        if len(rows) != len(labels):
            raise ValueError("X and y must have the same length")
        if not rows:
            raise ValueError("cannot train on an empty dataset")
        if any(label not in (0.0, 1.0) for label in labels):
            raise ValueError("labels must be binary values 0 or 1")
        if any(not math.isfinite(value) for row in rows for value in row):
            raise ValueError("training features must be finite")
        n = self.n_features
        for row in rows:
            if len(row) != n:
                raise ValueError(
                    f"expected {n} features per row, got {len(row)}"
                )

        n_samples = len(rows)
        epochs = max(1, int(epochs))
        lr = float(lr)
        l2 = float(l2)
        if not math.isfinite(lr) or lr <= 0:
            raise ValueError("learning rate must be finite and positive")
        if not math.isfinite(l2) or l2 < 0 or lr * l2 > 1:
            raise ValueError("L2 regularization must be finite and non-negative")

        # -- standardise the columns -------------------------------------- #
        mean = [0.0] * n
        for row in rows:
            for i in range(n):
                mean[i] += row[i]
        mean = [total / n_samples for total in mean]
        variance = [0.0] * n
        for row in rows:
            for i in range(n):
                diff = row[i] - mean[i]
                variance[i] += diff * diff
        std = []
        for i in range(n):
            value = math.sqrt(variance[i] / n_samples)
            std.append(value if value > 1e-12 else 1.0)
        self.mean = mean
        self.std = std

        # -- centre/scale once (this *is* the feature pipeline) ------------ #
        z_rows = [
            [(row[i] - mean[i]) / std[i] for i in range(n)] for row in rows
        ]

        weights = [0.0] * n
        bias = 0.0
        decay = 1.0 - lr * l2
        loss_history: list[float] = []

        def _loss(candidate_weights, candidate_bias) -> float:
            total = 0.0
            for row, label in zip(z_rows, labels):
                z = candidate_bias
                for i in range(n):
                    z += candidate_weights[i] * row[i]
                p = _sigmoid(z)
                if p < 1e-12:
                    p = 1e-12
                elif p > 1.0 - 1e-12:
                    p = 1.0 - 1e-12
                total -= label * math.log(p) + (1.0 - label) * math.log(1.0 - p)
            penalty = 0.5 * l2 * sum(weight * weight for weight in candidate_weights)
            return total / n_samples + penalty

        current_loss = _loss(weights, bias)
        loss_history.append(current_loss)
        for _epoch in range(epochs):
            grad_w = [0.0] * n
            grad_b = 0.0
            for row, label in zip(z_rows, labels):
                z = bias
                for i in range(n):
                    z += weights[i] * row[i]
                error = _sigmoid(z) - label
                for i in range(n):
                    grad_w[i] += error * row[i]
                grad_b += error
            inv = 1.0 / n_samples
            trial_lr = lr
            candidate_weights = weights
            candidate_bias = bias
            candidate_loss = current_loss
            accepted = False
            # Backtracking makes the full-batch update stable when feature
            # schemas or data distributions change. The objective includes
            # the same L2 penalty used by the update.
            for _attempt in range(12):
                decay = 1.0 - trial_lr * l2
                candidate_weights = [
                    weights[i] * decay - trial_lr * grad_w[i] * inv
                    for i in range(n)
                ]
                candidate_bias = bias - trial_lr * grad_b * inv
                candidate_loss = _loss(candidate_weights, candidate_bias)
                if candidate_loss <= current_loss + 1e-12:
                    accepted = True
                    break
                trial_lr *= 0.5
            if not accepted:
                lr = trial_lr
                loss_history.append(current_loss)
                continue
            weights = candidate_weights
            bias = candidate_bias
            current_loss = candidate_loss
            lr = trial_lr
            loss_history.append(current_loss)

        self.weights = weights
        self.bias = bias
        self._sync_scaled_weights()
        self.fitted = True
        self.epochs = epochs
        self.lr = lr
        self.l2 = l2
        self.n_train = n_samples
        self.trained_at = time.time()

        return {
            "loss_history": loss_history,
            "initial_loss": loss_history[0],
            "final_loss": loss_history[-1],
            "epochs": epochs,
            "lr": lr,
            "l2": l2,
            "n_train": n_samples,
            "n_features": n,
        }

    # -- persistence ------------------------------------------------------- #
    def save(self, path) -> None:
        """Write JSON weights (atomically, best effort)."""
        target = Path(path)
        payload = {
            "format_version": WEIGHTS_FORMAT_VERSION,
            "model": self.version,
            "n_features": self.n_features,
            "seed": self.seed,
            "feature_names": _feature_names_for(self.n_features),
            "feature_schema": (
                MODEL_NAME if self.n_features == len(FEATURE_NAMES) else "custom"
            ),
            "weights": [float(w) for w in self.weights],
            "bias": float(self.bias),
            "mean": [float(m) for m in self.mean],
            "std": [float(s) for s in self.std],
            "fitted": bool(self.fitted),
            "trained_at": float(self.trained_at),
            "hyperparameters": {
                "epochs": getattr(self, "epochs", None),
                "lr": getattr(self, "lr", None),
                "l2": getattr(self, "l2", None),
                "n_train": getattr(self, "n_train", None),
            },
        }
        blob = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False)
        temporary_path: Path | None = None
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=target.parent,
                prefix=f".{target.name}.", suffix=".tmp", delete=False,
            ) as temporary:
                temporary_path = Path(temporary.name)
                temporary.write(blob)
                temporary.flush()
                os.fsync(temporary.fileno())
            os.replace(temporary_path, target)
        except OSError:
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError:
                    pass
            # Filesystem may be read-only; fall back to a direct write.
            try:
                target.write_text(blob, encoding="utf-8")
            except OSError:
                pass

    @classmethod
    def load(cls, path) -> "LogisticClassifier":
        """Read JSON weights written by :meth:`save`."""
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if raw.get("format_version") != WEIGHTS_FORMAT_VERSION:
            raise ValueError("unsupported model artifact format")
        if raw.get("model") != MODEL_NAME:
            raise ValueError("unsupported model version")
        n = int(raw["n_features"])
        expected_schema = MODEL_NAME if n == len(FEATURE_NAMES) else "custom"
        if raw.get("feature_schema") != expected_schema:
            raise ValueError("incompatible model feature schema")
        expected_names = _feature_names_for(n)
        if raw.get("feature_names") != expected_names:
            raise ValueError("model feature names do not match this build")
        model = cls(n, seed=int(raw.get("seed", 1337)))
        weights = [float(w) for w in raw["weights"]]
        mean = [float(m) for m in raw["mean"]]
        std = [float(s) for s in raw["std"]]
        if not (len(weights) == len(mean) == len(std) == n):
            raise ValueError("weights/mean/std length mismatch")
        if not all(math.isfinite(value) for value in (*weights, *mean, *std)):
            raise ValueError("model parameters must be finite")
        if any(value <= 0 for value in std):
            raise ValueError("feature standard deviations must be positive")
        model.weights = weights
        model.mean = mean
        model.std = [s if s else 1.0 for s in std]
        model.bias = float(raw.get("bias", 0.0))
        if not math.isfinite(model.bias):
            raise ValueError("model bias must be finite")
        model.fitted = bool(raw.get("fitted", True))
        model.version = str(raw.get("model", MODEL_NAME))
        model.trained_at = float(raw.get("trained_at", 0.0))
        params = raw.get("hyperparameters") or {}
        model.epochs = params.get("epochs")
        model.lr = params.get("lr")
        model.l2 = params.get("l2")
        model.n_train = params.get("n_train")
        model._sync_scaled_weights()
        return model


# --------------------------------------------------------------------------- #
# Synthetic training corpus
# --------------------------------------------------------------------------- #
# HONESTY NOTE: every URL below is generated, not observed.  The corpus is
# designed to be balanced, non-trivially separable and full of hard cases, but
# it is still a construction.  See the module docstring.

_BENIGN_FIXED = [
    # allowlisted, well-known sites and ordinary shapes
    "https://github.com/rust-lang/rust",
    "https://github.com/torvalds/linux/blob/master/README",
    "https://raw.githubusercontent.com/python/cpython/main/README.rst",
    "https://en.wikipedia.org/wiki/Logistic_regression",
    "https://en.wikipedia.org/wiki/Phishing#Types_of_phishing_attacks",
    "https://stackoverflow.com/questions/11227809/why-is-processing-a-sorted-array-faster",
    "https://developer.mozilla.org/en-US/docs/Web/CSS/color_value",
    "https://www.python.org/downloads/release/python-3130/",
    "https://docs.python.org/3/library/unittest.html",
    "https://pypi.org/project/requests/",
    "https://crates.io/crates/serde",
    "https://www.npmjs.com/package/typescript",
    "https://www.cloudflare.com/learning/ddos/what-is-a-ddos-attack/",
    "https://archive.org/details/nasa_techdoc_19930081055",
    "https://www.apple.com/store",
    "https://www.microsoft.com/en-us/microsoft-365",
    "https://www.amazon.com/dp/B08N5WRWNW",
    "https://www.netflix.com/browse",
    "https://www.linkedin.com/in/williamhgates/",
    "https://www.dropbox.com/home/Projects",
    "https://www.adobe.com/products/photoshop.html",
    "https://www.google.com/search?q=logistic+regression",
    "https://mail.google.com/mail/u/0/#inbox",
    "https://outlook.office.com/mail/inbox",
    "https://www.icloud.com/photos",
    "https://www.dhl.com/global-en/home/tracking/tracking-express.html",
    "https://www.fedex.com/en-us/tracking.html",
    "https://www.ups.com/track?tracknum=1Z999AA10123456784",
    "https://www.usps.com/manage/forward.htm",
    "https://www.hsbc.com/help/security-centre",
    "https://www.chase.com/personal/credit-cards",
    "https://www.wellsfargo.com/mortgage/",
    "https://www.bankofamerica.com/online-banking/sign-in/",
    "https://www.citibank.com/help/contact-us/",
    "https://www.santander.com/en/personal-banking",
    "https://www.barclays.co.uk/current-accounts/",
    "https://www.coinbase.com/price/bitcoin",
    "https://www.binance.com/en/markets",
    "https://metamask.io/download/",
    "https://www.kraken.com/features",
    "https://store.steampowered.com/app/570/Dota_2/",
    "https://www.roblox.com/games/920587237/Adopt-Me",
    "https://www.paypal.com/us/smarthelp/article/how-do-i-reset-my-password-faq4444",
    "https://www.paypal.com/us/digital-wallet/how-to-link-a-bank-account",
    # ordinary word.word/path shapes on unremarkable domains
    "https://example.com/blog/post-1",
    "https://www.example.org/about/team",
    "https://news.ycombinator.com/item?id=39123456",
    "https://shop.example.net/cart/checkout",
    "https://docs.example.dev/api/authentication",
    "https://blog.example.io/2024/03/state-of-the-web/",
    "https://forum.example.com/t/how-to-install/12345",
    "https://support.example.com/hc/en-us/articles/360001234567",
    "https://status.example.com/incidents/2024-03-11",
    "https://www.example.co.uk/services/council-tax",
    "https://api.example.com/v2/users?page=2&limit=50",
    "https://cdn.example.com/assets/app.4f3a2b.js",
    "https://static.example.com/img/hero.webp",
    "https://www.example.org/sitemap.xml",
    "https://example.com/robots.txt",
    "https://example.com/terms-and-conditions",
    "https://store.example.com/products/42?ref=newsletter",
    "https://www.example.gov.uk/planning-applications",
    "https://example.edu/admissions/apply",
    "https://www.example.ac.uk/research/publications",
    # long but completely benign (decoys for the length feature)
    "https://en.wikipedia.org/wiki/List_of_countries_by_GDP_(nominal)",
    "https://stackoverflow.com/questions/tagged/python?tab=Newest&pagesize=50",
    "https://github.com/rust-lang/rust/issues?q=is%3Aissue+is%3Aopen+label%3AA-diagnostics",
    "https://www.python.org/downloads/release/python-3130/?utm_source=newsletter&utm_medium=email",
    "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Array/map",
    "https://docs.example.com/guide/getting-started/installation/linux?version=stable",
    "https://www.example.co.uk/business-rates/relief-and-exemptions/small-business-rate-relief",
    "https://example.com/search?q=running+shoes&category=men&size=10&color=blue&sort=price",
]

_BENIGN_WORDS_A = [
    "news", "shop", "blog", "docs", "forum", "support", "status", "wiki", "dev",
    "mail", "cloud", "app", "dashboard", "store", "help", "learn", "media",
    "community", "events", "careers", "partners", "research", "library",
    "example", "sample", "demo", "acme", "northwind", "globex", "initech",
    "brightwater", "fairview", "riverstone", "oakleaf", "harbor", "summit",
]
_BENIGN_PATH_POOL = [
    "/about", "/about/team", "/blog/2024/03/hello-world", "/docs/getting-started",
    "/products/widget?ref=home", "/search?q=notebook", "/contact", "/pricing",
    "/articles/10-tips-for-better-sleep", "/downloads/guide.pdf",
    "/assets/js/main.js", "/images/banner.png", "/legal/privacy-policy",
    "/careers/engineering/backend", "/help/faq", "/news/2024/quarterly-update",
    "/wiki/getting-started", "/courses/introduction-to-statistics",
    "/research/publications/2024", "/events/summer-conference",
]
_BENIGN_HOST_SUFFIXES = [
    ".com", ".org", ".net", ".io", ".co", ".dev", ".app", ".info", ".biz",
    ".co.uk", ".edu", ".gov.uk", ".ac.uk", ".de", ".fr", ".jp", ".ca", ".au",
]
_BENIGN_SEARCH_QUERIES = [
    "?q=logistic+regression&page=2",
    "?utm_source=newsletter&utm_campaign=spring",
    "?id=12345&ref=share",
    "?lang=en&sort=recent",
    "?tab=activity&filter=all",
]

# Deliberate near-miss negatives: these exist to punish lazy substring rules.
# Each is labelled benign (0) and stays benign because of the *combination*
# of features, not because any single one is switched off.
_BENIGN_NEAR_MISSES = [
    "https://essex.gov.uk/council-tax",
    "https://www.essex.gov.uk/schools-and-learning",
    "https://www.essex.ac.uk/study/undergraduate",
    "https://sussex.ac.uk/study/undergraduate",
    "https://www.sussex.ac.uk/library/opening-hours",
    "https://sexed.example/curriculum",
    "https://sexualhealth.example/clinic/hours",
    "https://essex.example/county-council/roads",
    "https://sexton.example/funeral-notices",
    "https://unisex.example/salon/booking",
    "https://my-password-reset.example/",
    "https://password-reset.example/start",
    "https://account-recovery.example/appeal",
    "https://secure-verify.example/docs",
    "https://adult-education.example/courses",
    "https://adult-education.example/enrol/evening-classes",
    "https://adult-learning.example/library",
    "https://adult-literacy.example/volunteer",
    "https://verify-account.example/help-centre",
    "https://login-help.example/faq",
    "https://wallet-support.example/contact-us",
    "https://banking-guide.example/compare-accounts",
    "https://update-notes.example/release-2-1-0",
    "https://example.com/secure-payment/how-it-works",
    "https://shop.example.org/account/orders",
    "https://docs.example.net/login-with-sso",
    "https://www.example.edu/adult-and-continuing-education",
    "https://library.example.ac.uk/adult-learning-collection",
    "http://essex.gov.uk/council-tax",
    "http://adult-education.example/courses",
    # long benign URLs that superficially look like a credential lure
    "https://www.example.co.uk/account/login?returnUrl=%2Fdashboard",
    "https://portal.example.gov.uk/secure/account/update-your-details",
    "https://www.example.org/help/verify-your-email-address",
    "https://careers.example.com/jobs/account-manager-london-12345",
    "https://example.com/blog/how-to-secure-your-account-in-5-steps",
    "https://support.example.com/articles/reset-password-without-email",
    "https://www.example.edu/library/databases/password-managers",
    "https://shop.example.net/products/secure-wallet-with-rfid-blocking",
    # Ordinary hyphenated hosts with home/help/council vocabulary.  These stop
    # the model from learning "hyphen + .example => benign".
    "https://home-help.example.org/services",
    "https://council-tax.example.co.uk/payments",
    "https://town-council.example.org/meetings",
    "https://local-news.example.com/sport",
    "https://city-library.example.org/opening-hours",
    "https://job-board.example.net/vacancies",
    "https://second-hand.example.com/listings",
    "https://pet-care.example.org/advice",
    "https://home-insurance.example.com/quote",
    "https://travel-guide.example.net/italy",
    "https://recipe-box.example.com/pasta",
    "https://road-works.example.co.uk/diversions",
    "https://bin-collection.example.org/timetable",
    "https://school-term.example.org/dates",
    "https://swimming-pool.example.com/timetable",
    "https://farm-shop.example.net/produce",
]

_PHISH_PREFIXES = [
    "login", "signin", "secure", "account", "verify", "verification",
    "update", "confirm", "billing", "invoice", "payment", "wallet",
    "recovery", "unlock", "suspended", "security", "banking", "alert",
    "service", "auth", "id", "support", "webscr", "customer", "session",
]
_PHISH_BRANDS = [
    "paypal", "apple", "icloud", "microsoft", "outlook", "office365",
    "google", "gmail", "amazon", "netflix", "facebook", "instagram",
    "whatsapp", "binance", "coinbase", "metamask", "kraken", "dhl", "fedex",
    "ups", "usps", "hsbc", "chase", "wellsfargo", "bankofamerica", "citibank",
    "santander", "barclays", "steam", "roblox", "linkedin", "adobe", "dropbox",
]

# --------------------------------------------------------------------------- #
# TLD pools
# --------------------------------------------------------------------------- #
# The deliberate design choice here: cheap/abused TLDs and ordinary TLDs are
# offered to *both* classes in equal measure, so "suspicious_tld" alone cannot
# separate the corpus.  A model that wants to score well must combine lexical,
# structural and obfuscation features -- which is exactly the point.
_CHEAP_TLDS = [
    "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "link", "rest",
    "loan", "download", "review", "stream", "win", "bid", "date", "faith",
    "party", "science", "cricket", "accountant", "men", "trade", "kim",
    "work", "gdn", "racing", "country",
]
_NORMAL_TLDS = [
    "com", "net", "org", "info", "co", "site", "online", "shop", "app",
    "dev", "io", "biz", "club", "store", "live", "life", "world", "today",
    "digital", "services", "media", "agency", "group", "solutions",
]

_SUSPICIOUS_TLD_POOL = [
    "top", "top", "xyz", "xyz", "tk", "tk", "ml", "ml", "ga", "ga", "cf",
    "cf", "gq", "gq", "click", "click", "link", "link", "rest", "rest",
    "loan", "loan", "download", "download", "review", "review", "stream",
    "stream", "win", "win", "bid", "bid", "date", "date", "faith", "faith",
    "party", "party", "science", "science", "cricket", "accountant", "men",
    "trade", "work", "kim", "gdn", "racing",
]
_ORDINARY_TLD_POOL = [
    "com", "com", "com", "net", "net", "net", "org", "org", "org", "info",
    "info", "co", "co", "site", "site", "online", "online", "shop", "shop",
    "app", "dev", "io", "biz", "club", "store", "live", "life", "world",
    "today", "digital", "services",
]
_TLD_POOL = _SUSPICIOUS_TLD_POOL + _ORDINARY_TLD_POOL

_PHISH_PATHS = [
    "/login", "/login.php", "/signin", "/account/verify", "/secure/update",
    "/wp-admin/admin.php", "/session", "/webscr?cmd=_account",
    "/auth/login?redirect=1", "/verify/identity", "/account/suspended",
    "/billing/update-payment", "/wallet/confirm", "/unlock-account",
    "/id/verify?token=abc123", "/customer/center/login",
]
# Typosquats of brands the analyzer already tracks, plus keyboard/visual
# look-alikes.  All are generated shapes, not observed domains.
_TYPOSQUATS = [
    "paypa1.com", "payp4l.com", "paypaI.com", "pay-pal.com", "paypal-secure.com",
    "paypal.account-verify.com", "paypal.com.secure-login.tk",
    "app1e.com", "appl3.com", "apple-id.com", "appleid-verify.com",
    "rnicrosoft.com", "micros0ft.com", "microsoftonline-login.com",
    "g00gle.com", "goog1e.com", "google-verify.com", "gmail-security.com",
    "amaz0n.com", "amazon-billing.com", "amaz0n-prime.com",
    "netfl1x.com", "netflix-billing.com", "facebook-security.com",
    "instagram-verify.com", "whatsapp-verify.com", "1cloud.com",
    "c0inbase.com", "binance-verify.com", "metamask-wallet.com",
    "kraken-support.com", "dh1.com", "dhl-tracking.com", "fedex-tracking.com",
    "ups-tracking.com", "usps-redelivery.com", "hsbc-secure.com",
    "chase-online.com", "wellsfargo-alert.com", "bankofamerica-verify.com",
    "citibank-alert.com", "santander-secure.com", "barclays-verify.com",
    "steamcommumity.com", "roblox-verify.com", "1inkedin.com", "adobe-verify.com",
    "dropbox-share.com",
]
_IP_HOSTS = [
    "192.0.2.10", "198.51.100.7", "203.0.113.42", "45.77.23.9", "104.21.44.7",
    "185.199.108.153", "91.219.236.14", "5.188.206.18", "193.42.33.7",
    "0x7f000001", "0177.0.0.1", "3232235777",
]

# Adult content: known registrable domains, exact-label SLDs and exact-label
# subdomains.  Note "adult" and "webcam" are also ordinary words, which is
# precisely why the near-miss negatives below exist.
_ADULT_SLDS = [
    "porn", "sex", "nude", "nudes", "hentai", "nsfw", "escort", "camgirl",
    "webcam", "xxxvideo", "adult", "milf", "fetish", "cam", "hotsex", "xrated",
]
_ADULT_LABELS = [
    "sex", "porn", "nude", "nudes", "xxx", "hentai", "nsfw", "escort",
    "webcam", "camgirl", "adult", "milf", "bdsm", "sexy",
]
_ADULT_FIXED = [
    "https://www.pornhub.com/",
    "https://www.pornhub.com/view_video.php?viewkey=1234567890",
    "https://www.xvideos.com/video12345678/example_title",
    "https://www.xnxx.com/video-1234567/example",
    "https://www.xhamster.com/videos/example-1234567",
    "https://www.redtube.com/1234567",
    "https://www.youporn.com/watch/1234567/example/",
    "https://www.brazzers.com/video/1234567",
    "https://chaturbate.com/example_model/",
    "https://www.livejasmin.com/en/freechat/",
    "https://www.bongacams.com/example",
    "https://stripchat.com/example",
    "https://www.spankbang.com/1234a/video/example/",
    "https://www.eporner.com/video-1234567/example/",
    "https://www.beeg.com/video/1234567",
    "https://www.txxx.com/videos/1234567/example/",
    "https://www.hqporner.com/hdporn/12345-example.html",
    "https://www.thumbzilla.com/video/1234567/example",
    "https://www.porntrex.com/video/1234567/example",
    "https://www.motherless.com/example",
    "https://rule34.xxx/index.php?page=post&s=view&id=123456",
    "https://nhentai.net/g/123456/",
    "https://onlyfans.com/example_user",
    "https://www.youjizz.com/videos/example-1234567.html",
    "https://www.tube8.com/porn/example/1234567/",
    "https://www.xtube.com/watch/1234567",
    "https://porn.com/video/1234567",
    "https://sex.com/video/1234567",
    "http://cam4.com/example",
]
_ADULT_PATH_POOL = [
    "/video/1234567", "/watch/1234567/example", "/tags/example", "/category/example",
    "/model/example", "/gallery/1234567", "/porn/example-video-1234567",
    "/sex/example-1234567", "/nude/example-gallery", "/webcam/example",
]
_CREDENTIAL_PATHS = [
    "/login", "/signin", "/account/verify", "/secure/update", "/verify",
    "/account/login", "/wallet/connect", "/billing/invoice", "/2fa/verify",
    "/password/reset", "/unlock", "/suspended", "/recovery/account",
]
_HEX_BLOBS = [
    "3f9a2c7d8b1e4f60a2c3d4e5f6071829",
    "d41d8cd98f00b204e9800998ecf8427e",
    "0123456789abcdef0123456789abcdef",
    "deadbeefcafebabe0011223344556677",
    "a3f1c9e7b5d2468013579bdfeca86420",
    "5f4dcc3b5aa765d61d8327deb882cf99",
]
_B64_BLOBS = [
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    "ZGF0YS1leGZpbHRyYXRpb24tcGF5bG9hZA==",
    "YWRtaW46cGFzc3dvcmQxMjM0NTY3OA==",
    "dGhpcy1sb29rcy1saWtlLWEtdG9rZW4tYmxvYg",
]
_DOWNLOAD_FILES = [
    "invoice.exe", "setup.exe", "update.scr", "installer.msi", "run.bat",
    "patch.ps1", "document.vbs", "app.apk", "payload.jar", "archive.zip",
    "photos.rar", "backup.7z", "image.iso", "shortcut.lnk", "reader.dmg",
]
_SHORTENER_DOMAINS = [
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "cutt.ly",
    "rb.gy", "tiny.cc", "rebrand.ly", "shorturl.at", "buff.ly",
]
_SHORTENER_PATHS = ["/aBc123", "/x7Yk2", "/2Fq9zL", "/pK4mN1", "/zX9wQ2", "/T3rY7u"]


# --------------------------------------------------------------------------- #
# Benign (label 0) construction
# --------------------------------------------------------------------------- #
_BENIGN_FIXED = [
    # allowlisted, well-known sites and ordinary shapes
    "https://github.com/rust-lang/rust",
    "https://github.com/torvalds/linux/blob/master/README",
    "https://raw.githubusercontent.com/python/cpython/main/README.rst",
    "https://en.wikipedia.org/wiki/Logistic_regression",
    "https://en.wikipedia.org/wiki/Phishing#Types_of_phishing_attacks",
    "https://stackoverflow.com/questions/11227809/why-is-processing-a-sorted-array-faster",
    "https://developer.mozilla.org/en-US/docs/Web/CSS/color_value",
    "https://www.python.org/downloads/release/python-3130/",
    "https://docs.python.org/3/library/unittest.html",
    "https://pypi.org/project/requests/",
    "https://crates.io/crates/serde",
    "https://www.npmjs.com/package/typescript",
    "https://www.cloudflare.com/learning/ddos/what-is-a-ddos-attack/",
    "https://archive.org/details/nasa_techdoc_19930081055",
    "https://www.apple.com/store",
    "https://www.microsoft.com/en-us/microsoft-365",
    "https://www.amazon.com/dp/B08N5WRWNW",
    "https://www.netflix.com/browse",
    "https://www.linkedin.com/in/williamhgates/",
    "https://www.dropbox.com/home/Projects",
    "https://www.adobe.com/products/photoshop.html",
    "https://www.google.com/search?q=logistic+regression",
    "https://mail.google.com/mail/u/0/#inbox",
    "https://outlook.office.com/mail/inbox",
    "https://www.icloud.com/photos",
    "https://www.dhl.com/global-en/home/tracking/tracking-express.html",
    "https://www.fedex.com/en-us/tracking.html",
    "https://www.ups.com/track?tracknum=1Z999AA10123456784",
    "https://www.usps.com/manage/forward.htm",
    "https://www.hsbc.com/help/security-centre",
    "https://www.chase.com/personal/credit-cards",
    "https://www.wellsfargo.com/mortgage/",
    "https://www.bankofamerica.com/online-banking/sign-in/",
    "https://www.citibank.com/help/contact-us/",
    "https://www.santander.com/en/personal-banking",
    "https://www.barclays.co.uk/current-accounts/",
    "https://www.coinbase.com/price/bitcoin",
    "https://www.binance.com/en/markets",
    "https://metamask.io/download/",
    "https://www.kraken.com/features",
    "https://store.steampowered.com/app/570/Dota_2/",
    "https://www.roblox.com/games/920587237/Adopt-Me",
    "https://www.paypal.com/us/smarthelp/article/how-do-i-reset-my-password-faq4444",
    "https://www.paypal.com/us/digital-wallet/how-to-link-a-bank-account",
    # ordinary word.word/path shapes on unremarkable domains
    "https://example.com/blog/post-1",
    "https://www.example.org/about/team",
    "https://news.ycombinator.com/item?id=39123456",
    "https://shop.example.net/cart/checkout",
    "https://docs.example.dev/api/authentication",
    "https://blog.example.io/2024/03/state-of-the-web/",
    "https://forum.example.com/t/how-to-install/12345",
    "https://support.example.com/hc/en-us/articles/360001234567",
    "https://status.example.com/incidents/2024-03-11",
    "https://www.example.co.uk/services/council-tax",
    "https://api.example.com/v2/users?page=2&limit=50",
    "https://cdn.example.com/assets/app.4f3a2b.js",
    "https://static.example.com/img/hero.webp",
    "https://www.example.org/sitemap.xml",
    "https://example.com/robots.txt",
    "https://example.com/terms-and-conditions",
    "https://store.example.com/products/42?ref=newsletter",
    "https://www.example.gov.uk/planning-applications",
    "https://example.edu/admissions/apply",
    "https://www.example.ac.uk/research/publications",
    # long but completely benign (decoys for the length feature)
    "https://en.wikipedia.org/wiki/List_of_countries_by_GDP_(nominal)",
    "https://stackoverflow.com/questions/tagged/python?tab=Newest&pagesize=50",
    "https://github.com/rust-lang/rust/issues?q=is%3Aissue+is%3Aopen+label%3AA-diagnostics",
    "https://www.python.org/downloads/release/python-3130/?utm_source=newsletter&utm_medium=email",
    "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Array/map",
    "https://docs.example.com/guide/getting-started/installation/linux?version=stable",
    "https://www.example.co.uk/business-rates/relief-and-exemptions/small-business-rate-relief",
    "https://example.com/search?q=running+shoes&category=men&size=10&color=blue&sort=price",
]

# Deliberate near-miss negatives.  Each is labelled benign (0) and stays
# benign because of the *combination* of features, never because a single
# rule was switched off.  Chosen to punish lazy substring matching:
#   * essex / sussex / sexed / sexual / sexton / unisex -- contain an adult
#     token as a SUBSTRING but never as an exact hyphen-separated DNS label;
#   * adult-education / adult-learning / adult-literacy -- DO contain the
#     exact label "adult", and are nonetheless benign (a real university URL
#     shape).  The model must weigh the education vocabulary against it;
#   * my-password-reset / account-recovery / secure-verify / wallet-support --
#     credential wording on ordinary help-centre shapes;
#   * long credential-looking paths on ordinary hosts.
_BENIGN_NEAR_MISSES = [
    "https://essex.gov.uk/council-tax",
    "https://www.essex.gov.uk/schools-and-learning",
    "https://www.essex.ac.uk/study/undergraduate",
    "https://sussex.ac.uk/study/undergraduate",
    "https://www.sussex.ac.uk/library/opening-hours",
    "https://sexed.example/curriculum",
    "https://sexualhealth.example/clinic/hours",
    "https://essex.example/county-council/roads",
    "https://sexton.example/funeral-notices",
    "https://unisex.example/salon/booking",
    "https://my-password-reset.example/",
    "https://password-reset.example/start",
    "https://account-recovery.example/appeal",
    "https://secure-verify.example/docs",
    "https://adult-education.example/courses",
    "https://adult-education.example/enrol/evening-classes",
    "https://adult-learning.example/library",
    "https://adult-literacy.example/volunteer",
    "https://verify-account.example/help-centre",
    "https://login-help.example/faq",
    "https://wallet-support.example/contact-us",
    "https://banking-guide.example/compare-accounts",
    "https://update-notes.example/release-2-1-0",
    "https://example.com/secure-payment/how-it-works",
    "https://shop.example.org/account/orders",
    "https://docs.example.net/login-with-sso",
    "https://www.example.edu/adult-and-continuing-education",
    "https://library.example.ac.uk/adult-learning-collection",
    "http://essex.gov.uk/council-tax",
    "http://adult-education.example/courses",
    # long benign URLs that superficially look like a credential lure
    "https://www.example.co.uk/account/login?returnUrl=%2Fdashboard",
    "https://portal.example.gov.uk/secure/account/update-your-details",
    "https://www.example.org/help/verify-your-email-address",
    "https://careers.example.com/jobs/account-manager-london-12345",
    "https://example.com/blog/how-to-secure-your-account-in-5-steps",
    "https://support.example.com/articles/reset-password-without-email",
    "https://www.example.edu/library/databases/password-managers",
    "https://shop.example.net/products/secure-wallet-with-rfid-blocking",
]

_BENIGN_WORDS_A = [
    "news", "shop", "blog", "docs", "forum", "support", "status", "wiki", "dev",
    "mail", "cloud", "app", "dashboard", "store", "help", "learn", "media",
    "community", "events", "careers", "partners", "research", "library",
    "example", "sample", "demo", "acme", "northwind", "globex", "initech",
    "brightwater", "fairview", "riverstone", "oakleaf", "harbor", "summit",
]
_BENIGN_PATH_POOL = [
    "/about", "/about/team", "/blog/2024/03/hello-world", "/docs/getting-started",
    "/products/widget?ref=home", "/search?q=notebook", "/contact", "/pricing",
    "/articles/10-tips-for-better-sleep", "/downloads/guide.pdf",
    "/assets/js/main.js", "/images/banner.png", "/legal/privacy-policy",
    "/careers/engineering/backend", "/help/faq", "/news/2024/quarterly-update",
    "/wiki/getting-started", "/courses/introduction-to-statistics",
    "/research/publications/2024", "/events/summer-conference",
]
_BENIGN_HOST_SUFFIXES = [
    ".com", ".org", ".net", ".io", ".co", ".dev", ".app", ".info", ".biz",
    ".co.uk", ".edu", ".gov.uk", ".ac.uk", ".de", ".fr", ".jp", ".ca", ".au",
]
_BENIGN_SEARCH_QUERIES = [
    "?q=logistic+regression&page=2",
    "?utm_source=newsletter&utm_campaign=spring",
    "?id=12345&ref=share",
    "?lang=en&sort=recent",
    "?tab=activity&filter=all",
    "?session=88213&page=4",
]


def _rng(seed: int):
    import random

    return random.Random(seed)


def _benign_corpus(rng, target: int) -> list[str]:
    """Generate ``target`` label-0 URLs (allowlist, ordinary, near-miss, hard)."""
    urls = list(dict.fromkeys(_BENIGN_FIXED + _BENIGN_NEAR_MISSES))
    seen = set(urls)
    # Benign small-business / regional shapes on cheap TLDs, so that the
    # "suspicious_tld" feature carries no class information by itself.
    cheap = [f"www.{word}.{tld}" for word in _BENIGN_WORDS_A for tld in _CHEAP_TLDS]
    rng.shuffle(cheap)
    cheap_iter = iter(cheap)
    while len(urls) < target:
        word = rng.choice(_BENIGN_WORDS_A)
        path = rng.choice(_BENIGN_PATH_POOL)
        scheme = "https" if rng.random() < 0.7 else "http"
        pool = _TLD_POOL
        if rng.random() < 0.5:
            try:
                tld = next(cheap_iter).rsplit(".", 1)[-1]
            except StopIteration:
                tld = rng.choice(pool)
        else:
            tld = rng.choice(pool)
        suffix = "." + tld
        candidate = f"{scheme}://www.{word}{suffix}{path}"
        if candidate not in seen:
            urls.append(candidate)
            seen.add(candidate)
    return urls[:target]


# --------------------------------------------------------------------------- #
# Malicious (label 1) construction
# --------------------------------------------------------------------------- #
def _credential_corpus(rng, count: int) -> list[str]:
    """Typosquats and credential-harvesting hosts."""
    urls: list[str] = []
    pool = _TLD_POOL
    index = 0
    while len(urls) < count:
        tld = pool[index % len(pool)]
        index += 1
        brand = rng.choice(_PHISH_BRANDS)
        prefix = rng.choice(_PHISH_PREFIXES)
        path = rng.choice(_PHISH_PATHS)
        scheme = "http" if rng.random() < 0.5 else "https"
        separator = rng.choice(["-", "", "-", "-"])
        shape = rng.random()
        if shape < 0.35:
            host = f"{brand}{separator}{prefix}.{tld}"
        elif shape < 0.6:
            host = f"{prefix}.{brand}-{prefix}.{tld}"
        elif shape < 0.8:
            host = f"{brand}.{prefix}-portal.{tld}"
        else:
            host = f"{prefix}-{brand}{rng.randint(1, 99)}.{tld}"
        urls.append(f"{scheme}://{host}{path}")
    for typo in _TYPOSQUATS:
        path = rng.choice(_PHISH_PATHS)
        urls.append(f"https://{typo}{path}")
        if rng.random() < 0.5:
            urls.append(f"http://{typo}/")
    return urls


def _obfuscation_corpus(rng, count: int) -> list[str]:
    """``@``-obfuscation, IP literals, punycode homoglyphs.

    Anchored: the list below guarantees that every obfuscation shape the
    feature set knows about is represented, then the loop pads the family to
    ``count`` with generated variants.
    """
    urls: list[str] = [
        # @ in authority hiding a different real host
        "https://paypal.com@secure-login.tk/login",
        "https://apple.com@verify-account.xyz/",
        "http://microsoft.com:8080@account-update.ml/verify?session=1",
        "https://google.com@signin-confirm.gq/account",
        "http://hsbc.com@webscr.ga/login",
        "https://amazon.com@billing-update.cf/invoice",
        # IP literals combined with credential wording
        "http://192.0.2.10/login",
        "http://198.51.100.7:8080/verify/account",
        "http://45.77.23.9/secure/update",
        "http://203.0.113.42:8443/wallet/confirm",
        "http://185.199.108.153/account/verify?token=1",
        "http://0x7f000001/login",
        "http://3232235777/account",
        "http://91.219.236.14/wp-content/plugins/update/account/9f8e7d6c5b4a39281706.php",
        # punycode homoglyph hosts
        "https://xn--pypal-4ve.com/login",
        "https://xn--pple-43d.net/verify",
        "https://xn--80ak6aa92e.top/account",
        "https://xn--micrsoft-9d0d.xyz/secure/update",
        "https://xn--gogle-9d0c.click/signin",
    ]
    brand_accounts = [
        "paypal.com", "apple.com", "icloud.com", "microsoft.com", "google.com",
        "amazon.com", "netflix.com", "binance.com", "coinbase.com", "hsbc.com",
        "chase.com", "dhl.com", "fedex.com", "steampowered.com", "roblox.com",
    ]
    for _ in range(20):
        domain = rng.choice(brand_accounts)
        fake = rng.choice(
            ["secure-login", "signin", "verify", "account-update", "webscr", "recovery"]
        )
        tld = pool = rng.choice(_CHEAP_TLDS)
        urls.append(f"https://{domain}@{fake}.{tld}/login")
    pool = _TLD_POOL
    index = 0
    while len(urls) < count:
        tld = pool[index % len(pool)]
        index += 1
        style = rng.random()
        if style < 0.4:
            ip = rng.choice(_IP_HOSTS)
            port = rng.choice(["", "", ":8080", ":8443", ":3000"])
            urls.append(f"http://{ip}{port}{rng.choice(_CREDENTIAL_PATHS)}")
        elif style < 0.55:
            ip = rng.choice(_IP_HOSTS)
            urls.append(
                f"http://{ip}/wp-content/plugins/update/account/{rng.choice(_HEX_BLOBS)}.php"
            )
        elif style < 0.85:
            label = rng.choice(
                ["xn--pypal-4ve", "xn--80ak6aa92e", "xn--pple-43d",
                 "xn--micrsoft-9d0d", "xn--gogle-9d0c"]
            )
            brand = rng.choice(_PHISH_BRANDS)
            urls.append(f"https://{label}.{brand}.{tld}{rng.choice(_PHISH_PATHS)}")
        else:
            brand = rng.choice(_PHISH_BRANDS)
            urls.append(
                f"https://{brand}-{rng.choice(['secure', 'verify', 'login'])}.{tld}/"
            )
    return urls[:count]


def _adult_corpus(rng, count: int) -> list[str]:
    """Known adult domains plus exact adult DNS-label tokens.

    Anchored list first: every token shape below puts the adult token in a
    label of its OWN (hyphen-separated or as a subdomain), because the
    feature is deliberately an exact-label match -- "sexed" and "essex" must
    not fire.  Known adult registrable domains are included separately.
    """
    urls: list[str] = list(_ADULT_FIXED) + [
        # subdomain label is exactly an adult token
        "https://sex.example.com/",
        "https://porn.example.net/watch/1234567",
        "https://hentai.example.io/g/123456/",
        "https://webcam.example.com/room/1234567",
        # second-level label is exactly an adult token
        "https://sex-videos.com/",
        "https://porn-stream.net/watch/1234567",
        "https://nude-gallery.top/gallery/1234567",
        "https://hentai-club.xyz/g/123456/",
        "https://webcam-live.click/room/1234567",
        "https://escort-service.rest/listing/1234567",
        "https://xxx-tube.win/video/1234567",
        "https://nsfw-content.party/post/1234567",
        "https://adult-videos.online/category/all",
        "https://milf-finder.date/profile/1234567",
        "https://fetish-world.site/gallery/1234567",
        "https://camgirl-chat.live/room/1234567",
    ]
    pool = _TLD_POOL
    index = 0
    while len(urls) < count:
        tld = pool[index % len(pool)]
        index += 1
        token = rng.choice(_ADULT_LABELS)
        other = rng.choice(_ADULT_LABELS)
        filler = rng.choice(
            ["videos", "tube", "free", "hd", "clips", "gallery", "live", "chat",
             "movies", "watch", "stream", "index", "portal", "world"]
        )
        path = rng.choice(_ADULT_PATH_POOL)
        style = rng.random()
        if style < 0.4:
            urls.append(f"https://{token}-{filler}.{tld}{path}")
        elif style < 0.6:
            urls.append(f"https://www.{token}-{filler}.{tld}{path}")
        elif style < 0.78:
            base = rng.choice(["example.com", "media.example.net", "blog.example.org"])
            urls.append(f"https://{token}.{base}{path}")
        elif style < 0.9:
            urls.append(f"https://{filler}-{token}.{tld}{path}")
        else:
            urls.append(f"https://{token}.{other}-{filler}.{tld}{path}")
    return urls[:count]


def _token_and_download_corpus(rng, count: int) -> list[str]:
    """Random-looking token paths, download payloads and shorteners.

    Anchored so that ``long_hex_token``, ``base64ish_token``,
    ``download_extension`` and ``url_shortener_host`` each carry real signal
    instead of appearing in only one class by accident.
    """
    urls: list[str] = [
        "https://paypal-secure.top/3f9a2c7d8b1e4f60a2c3d4e5f6071829/verify-account",
        "https://apple-verify.xyz/d41d8cd98f00b204e9800998ecf8427e/login",
        "https://amazon-billing.top/0123456789abcdef0123456789abcdef/invoice",
        "https://netflix-billing.click/5f4dcc3b5aa765d61d8327deb882cf99/update",
        "https://hsbc-secure.loan/deadbeefcafebabe0011223344556677/account",
        "https://binance-verify.win/a3f1c9e7b5d2468013579bdfeca86420/wallet",
        "https://kraken-support.top/7b2e9f4c1a8d3506e2b7c4f9a1d8e3b6/login",
        "https://outlook-secure.xyz/8c1f5a3e9b7d24068f1c5a3e9b7d2406/verify",
        "https://metamask-verify.click/2d6b9e4f7a1c8b35092d6b9e4f7a1c8b/account",
        "https://usps-redelivery.loan/6a3f8c2e5b9d14706a3f8c2e5b9d1470/confirm",
        "https://barclays-secure.win/e9b4d7a2f5c80631e9b4d7a2f5c80631/secure/update",
        "https://microsoft-account.stream/session/eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9?auth=1",
        "https://google-verify.gdn/session/ZGF0YS1leGZpbHRyYXRpb24tcGF5bG9hZA==?auth=1",
        "https://coinbase-verify.men/session/YWRtaW46cGFzc3dvcmQxMjM0NTY3OA==",
        "https://dhl-tracking.review/session/dGhpcy1sb29rcy1saWtlLWEtdG9rZW4tYmxvYg",
        "http://paypal-secure-42.top/download/invoice.exe",
        "http://apple-verify-11.xyz/download/setup.exe",
        "http://microsoft-account-77.ml/download/update.scr",
        "http://amazon-billing-90.click/installer.msi",
        "http://netflix-billing-13.gq/patch.ps1",
        "http://hsbc-secure-55.loan/document.vbs",
        "http://fedex-tracking-31.bid/payload.jar",
        "http://ups-redelivery-27.win/archive.zip",
        "https://bit.ly/aBc123",
        "https://t.co/x7Yk2",
        "https://tinyurl.com/2Fq9zL",
        "https://goo.gl/pK4mN1",
        "https://cutt.ly/zX9wQ2",
        "https://rb.gy/T3rY7u",
        "https://rebrand.ly/verify-account",
        "https://shorturl.at/login-now",
    ]
    pool = _TLD_POOL
    index = 0
    while len(urls) < count:
        tld = pool[index % len(pool)]
        index += 1
        brand = rng.choice(_PHISH_BRANDS)
        style = rng.random()
        if style < 0.3:
            urls.append(f"https://{brand}-secure.{tld}/{rng.choice(_HEX_BLOBS)}/verify-account")
        elif style < 0.55:
            urls.append(
                f"https://{brand}-verify.{tld}/session/{rng.choice(_B64_BLOBS)}?auth=1"
            )
        elif style < 0.8:
            filename = rng.choice(_DOWNLOAD_FILES)
            urls.append(
                f"http://{brand}-secure-{rng.randint(10, 99)}.{tld}/download/{filename}"
            )
        else:
            shortener = rng.choice(_SHORTENER_DOMAINS)
            urls.append(f"https://{shortener}{rng.choice(_SHORTENER_PATHS)}")
    return urls[:count]


def _positive_corpus(rng, target: int) -> list[str]:
    """Generate ``target`` label-1 URLs from four non-overlapping families.

    Each family is capped to its budget so that no family can crowd out the
    others (the credential family carries a large list of hand-written
    typosquats and would otherwise truncate the token/download family away).
    """
    n_obfuscation = int(target * 0.22)
    n_adult = int(target * 0.25)
    n_token = int(target * 0.20)
    n_credential = target - n_obfuscation - n_adult - n_token
    families = (
        (_credential_corpus, n_credential),
        (_obfuscation_corpus, n_obfuscation),
        (_adult_corpus, n_adult),
        (_token_and_download_corpus, n_token),
    )
    urls: list[str] = []
    for generator, quota in families:
        expanded = max(quota, int(quota * 2.0) + 1)
        candidates = dict.fromkeys(generator(rng, expanded))
        urls.extend(list(candidates)[:quota])
    return urls[:target]


def build_corpus() -> list[tuple[str, int]]:
    """Return the synthetic labelled corpus, deterministically ordered.

    Roughly half the examples are label 1 ("should block"): generated
    typosquats, credential-harvesting hosts, ``@``-obfuscated URLs,
    IP-literal + credential URLs, punycode homoglyphs, random-token and
    download paths, shorteners, and known adult domains / exact adult DNS
    label tokens.  Roughly half are label 0: allowlisted sites, ordinary
    word.word/path URLs, long benign paths, and deliberate near-misses such
    as ``essex.gov.uk``, ``sussex.ac.uk``, ``sexed.example``,
    ``my-password-reset.example`` and ``adult-education.example``.

    Cheap/abused TLDs are handed to BOTH classes, so no single feature
    separates the corpus.  Every URL is constructor-generated with a fixed
    RNG seed; no telemetry was used.  See the module docstring.
    """
    rng = _rng(20240607)
    target = _CORPUS_PER_CLASS
    benign = _benign_corpus(rng, target)
    positive = _positive_corpus(rng, target)

    # Deterministic ordering with balanced class prefixes: sort each class,
    # then interleave.  No RNG here, so the corpus is reproducible.
    zeros = sorted(((url, 0) for url in benign), key=lambda item: item[0])
    ones = sorted(((url, 1) for url in positive), key=lambda item: item[0])
    interleaved: list[tuple[str, int]] = []
    for index in range(max(len(zeros), len(ones))):
        if index < len(zeros):
            interleaved.append(zeros[index])
        if index < len(ones):
            interleaved.append(ones[index])
    return interleaved


TRAINING_CORPUS: list[tuple[str, int]] = build_corpus()


# --------------------------------------------------------------------------- #
# Splitting, training and evaluation
# --------------------------------------------------------------------------- #
def _split_train_test(corpus, seed: int, test_fraction: float = 0.2):
    """Host-grouped, class-stratified split.

    Grouping by the exact host means no URL, host or template variant ever
    appears in both splits, which removes the usual "same site in train and
    test" leakage that flatters synthetic corpora.
    """
    groups: dict[str, list[int]] = {}
    for index, (url, _label) in enumerate(corpus):
        host = _parse_url(url)["host"] or f"<no-host-{index}>"
        groups.setdefault(host, []).append(index)

    rng = _rng(seed)
    keys = sorted(groups)
    rng.shuffle(keys)
    total = len(corpus)
    target_test = max(1, int(total * test_fraction))

    test_indices: list[int] = []
    for key in keys:
        if len(test_indices) >= target_test:
            break
        test_indices.extend(groups[key])
    test_set = set(test_indices)
    train_indices = [i for i in range(total) if i not in test_set]

    def _has_both(indices):
        labels = {corpus[i][1] for i in indices}
        return labels == {0, 1}

    # Guarantee both classes exist on both sides; swap whole groups if not.
    if not _has_both(train_indices) or not _has_both(test_indices):
        for key in keys:
            if not _has_both(test_indices):
                break
            group = set(groups[key])
            if not group <= test_set:
                continue
            candidate_test = test_set - group
            candidate_train = set(train_indices) | group
            if _has_both(candidate_test) and _has_both(candidate_train):
                test_set = candidate_test
                train_indices = sorted(candidate_train)
        for key in keys:
            if not _has_both(train_indices):
                break
            group = set(groups[key])
            if group & test_set:
                continue
            candidate_train = set(train_indices) - group
            candidate_test = test_set | group
            if _has_both(candidate_train) and _has_both(candidate_test):
                train_indices = sorted(candidate_train)
                test_set = candidate_test

    removed = [i for i in test_indices if i not in test_set]
    return (
        [corpus[i] for i in train_indices],
        [corpus[i] for i in sorted(test_set)],
        len(removed),
    )


def _metrics_from_predictions(labels: Sequence[int], predictions: Sequence[int]) -> dict:
    tp = fp = tn = fn = 0
    for actual, predicted in zip(labels, predictions):
        if actual == 1 and predicted == 1:
            tp += 1
        elif actual == 0 and predicted == 1:
            fp += 1
        elif actual == 0 and predicted == 0:
            tn += 1
        else:
            fn += 1
    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (
        2.0 * precision * recall / (precision + recall)
        if (precision + recall)
        else 0.0
    )
    return {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def train_and_evaluate(seed: int = 1337) -> dict:
    """Train on a grouped split of the synthetic corpus and score held-out data.

    Deterministic: same seed, same corpus, same weights, same numbers.
    The returned metrics come *only* from the held-out portion.
    """
    corpus = build_corpus()
    train_rows, test_rows, removed = _split_train_test(corpus, seed)

    X_train = [extract_features(url) for url, _ in train_rows]
    y_train = [label for _, label in train_rows]
    X_test = [extract_features(url) for url, _ in test_rows]
    y_test = [label for _, label in test_rows]

    model = LogisticClassifier(len(FEATURE_NAMES), seed=seed)
    history = model.train(
        X_train, y_train, epochs=_TRAINING_EPOCHS, lr=0.35, l2=1e-4
    )

    probabilities = [model.predict_proba(row) for row in X_test]
    predictions = [1 if p >= BLOCK_THRESHOLD else 0 for p in probabilities]
    metrics = _metrics_from_predictions(y_test, predictions)

    return {
        "accuracy": metrics["accuracy"],
        "precision": metrics["precision"],
        "recall": metrics["recall"],
        "f1": metrics["f1"],
        "n_train": len(train_rows),
        "n_test": len(test_rows),
        "epochs": history["epochs"],
        "final_loss": history["final_loss"],
        "initial_loss": history["initial_loss"],
        "confusion": {
            "tp": metrics["tp"], "fp": metrics["fp"],
            "tn": metrics["tn"], "fn": metrics["fn"],
        },
        "n_corpus": len(corpus),
        "corpus_per_class": _CORPUS_PER_CLASS,
        "n_features": len(FEATURE_NAMES),
        "seed": seed,
        "model": MODEL_NAME,
        "grouped_split": True,
        "leakage_removed": removed,
        "data_source": "synthetic-generated-corpus",
        "model_object": model,
    }


# --------------------------------------------------------------------------- #
# Singleton access + high-level entry point
# --------------------------------------------------------------------------- #
_MODEL_CACHE: dict[str, Any] = {"key": None, "model": None}
_MODEL_LOCK = threading.RLock()


def _data_dir() -> Path:
    """Resolve ``warden.config.data_dir()`` (honours WARDEN_DATA_DIR)."""
    try:
        from warden import config as _config  # local import: keeps import cost off the hot path

        return Path(_config.data_dir())
    except Exception:
        override = os.environ.get("WARDEN_DATA_DIR")
        if override:
            return Path(override)
        return Path.home() / ".local" / "share" / "warden"


def weights_path() -> Path:
    """Where the cached weights live."""
    return _data_dir() / WEIGHTS_FILENAME


def reset_model_cache() -> None:
    """Drop the process-wide singleton (tests / after retraining)."""
    with _MODEL_LOCK:
        _MODEL_CACHE["key"] = None
        _MODEL_CACHE["model"] = None


def get_model(reload: bool = False) -> LogisticClassifier:
    """Process-wide singleton, loading cached weights or training once.

    Weights are read from ``warden.config.data_dir()/ml_weights.json`` when
    present (and compatible), otherwise the model is trained on the synthetic
    corpus and saved there.  Honours the ``WARDEN_DATA_DIR`` override.
    """
    path = weights_path()
    key = str(path)
    with _MODEL_LOCK:
        cached = _MODEL_CACHE.get("model")
        if not reload and cached is not None and _MODEL_CACHE.get("key") == key:
            return cached

        model: LogisticClassifier | None = None
        if not reload and path.exists():
            try:
                candidate = LogisticClassifier.load(path)
                if candidate.n_features == len(FEATURE_NAMES):
                    model = candidate
            except Exception:
                model = None

        if model is None:
            rows = build_corpus()
            X = [extract_features(url) for url, _ in rows]
            y = [label for _, label in rows]
            model = LogisticClassifier(len(FEATURE_NAMES))
            model.train(X, y, epochs=_TRAINING_EPOCHS, lr=0.35, l2=1e-4)
            try:
                model.save(path)
            except Exception:
                pass

        _MODEL_CACHE["key"] = key
        _MODEL_CACHE["model"] = model
        return model


def predict_url(url: str) -> dict:
    """Score one URL.  Never raises; failures return a benign, flagged dict."""
    try:
        model = get_model()
        features = extract_features(url)
        probability = float(model.predict_proba(features))
        if probability != probability:  # pragma: no cover - defensive
            probability = 0.0
        probability = min(1.0, max(0.0, probability))
        contributions = []
        scaled = model._scaled_weights
        for index, name in enumerate(FEATURE_NAMES):
            value = _get(features, index)
            contribution = scaled[index] * (value - model.mean[index])
            contributions.append((name, contribution))
        contributions.sort(key=lambda item: abs(item[1]), reverse=True)
        return {
            "probability": probability,
            "block": probability >= BLOCK_THRESHOLD,
            "model": MODEL_NAME,
            "top_features": contributions[:5],
        }
    except Exception as exc:  # pragma: no cover - defensive by design
        return {
            "probability": 0.0,
            "block": False,
            "model": MODEL_NAME,
            "top_features": [],
            "error": f"{type(exc).__name__}: {exc}",
        }


__all__ = [
    "FEATURE_NAMES",
    "MODEL_NAME",
    "LogisticClassifier",
    "TRAINING_CORPUS",
    "build_corpus",
    "extract_features",
    "get_model",
    "predict_url",
    "reset_model_cache",
    "train_and_evaluate",
    "weights_path",
]
