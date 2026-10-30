/* WARDEN browser capture channel — shared helpers.
 *
 * Loaded in three contexts:
 *   - the MV3 service worker (classic worker, via importScripts)
 *   - extension pages (popup/options/onboarding, via <script src>)
 *   - the MAIN-world content script (via a dynamic <script> tag injected by
 *     content.js, so that the extractor stays a single implementation)
 *
 * This file MUST stay classic-script compatible: no `import`, no `export`,
 * no optional top-level await, no DOM access.
 *
 * Everything here is pure and synchronous. Nothing in this file performs a
 * network request (SRS FR-BX-07).
 *
 * Extractor parity note: the rules below deliberately mirror the Rust
 * implementation in rust/src/urlutil.rs (extract_urls / trim_trailing /
 * plausible_bare) so that URLs observed in the browser are treated the same
 * way as URLs observed from the clipboard.
 */

/* eslint-disable no-var */
var WARDEN = (function () {
  'use strict';

  // ------------------------------------------------------------------ //
  // Constants
  // ------------------------------------------------------------------ //

  /** Native messaging host name — frozen (FR-BX-11 / FR-NM-*). */
  var NATIVE_HOST = 'com.warden.agent';

  /** Wire contract version. Frozen. */
  var WIRE_VERSION = 1;

  /** Hard ceiling on an observed URL (native host contract). */
  var MAX_URL_LEN = 8192;

  /** SRS FR-BX-06: abort scanning bodies larger than 256 KiB. */
  var MAX_BODY_BYTES = 256 * 1024;

  /** SRS FR-BX-06: keep per-request work under ~1 ms. */
  var BUDGET_MS = 1;

  /** Maximum number of distinct URLs emitted from a single capture event. */
  var MAX_URLS_PER_EVENT = 8;

  /** Truncation applied to tab titles before they go on the wire. */
  var MAX_TITLE_LEN = 200;

  /** Truncation applied to page origins before they go on the wire. */
  var MAX_ORIGIN_LEN = 512;

  /** Storage keys. All state lives in chrome.storage.local (MV3 workers die). */
  var KEYS = {
    EXCLUDED_HOSTS: 'excludedHosts',
    INCOGNITO: 'observeIncognito',
    OBSERVE: 'observe',
    STATS: 'stats',
    TOKEN: 'nmToken',
    ONBOARDED: 'onboarded',
    // Site blocking (declarativeNetRequest rules). `blockingEnabled` is the
    // master opt-in and defaults to false (SRS C-06).
    BLOCKING: 'blockingEnabled',
    CUSTOM_BLOCKLIST: 'customBlocklist',
    HOST_BLOCKLIST: 'hostBlocklist'
  };

  /** Default observation toggles (all channels on). */
  var DEFAULT_OBSERVE = {
    navigation: true,
    request_body: true,
    form_submit: true,
    fetch: true,
    xhr: true,
    beacon: true
  };

  /**
   * TLDs that are *also* common source-file extensions.
   *
   * `.py` (Paraguay) and `.rs` (Serbia) are real ccTLDs, so `setup.py` and
   * `main.rs` parse as hostnames. Treating them as links wastes endpoint
   * requests and ships filenames — which can themselves be sensitive — off
   * the machine, so a bare match with one of these TLDs requires
   * corroborating structure (a path, a port, or userinfo).
   */
  var FILE_EXT_TLDS = { py: 1, rs: 1, sh: 1, pl: 1, md: 1 };

  /** Conservative common-TLD set, mirroring rust/src/urlutil.rs. */
  var COMMON_TLDS = {};
  (function () {
    var list = (
      'com net org edu gov mil int io co dev app ai info biz me us uk de fr nl ru cn jp br au ' +
      'ca ch it es se no fi pl in xyz top site online shop store link click live news blog pro ' +
      'mobi name tv cc ws to ly gd sh so gg be at dk ie nz za mx ar cl kr sg hk tw th vn id ph ' +
      'my tr il sa ae eg ng ke gh pk bd lk np ua cz sk hu ro bg gr hr si rs lt lv ee is pt lu mt ' +
      'cy by kz uz az ge am md al mk ba tech cloud systems email tools works codes run page wiki ' +
      'network digital agency company solutions services consulting studio design media group ' +
      'team host space website world today life zone plus one art fun icu vip win bid loan ' +
      'download review stream gdn racing date faith party science cricket accountant men trade ' +
      'webcam country kim work rest mom sex adult xxx zip mov'
    ).split(' ');
    for (var i = 0; i < list.length; i++) COMMON_TLDS[list[i]] = 1;
  })();

  // ------------------------------------------------------------------ //
  // Regexes
  // ------------------------------------------------------------------ //

  // Character class shared by all three patterns. Note the deliberate absence
  // of `)` — a trailing close paren almost always belongs to the surrounding
  // prose ("(see https://x/a)"), and excluding it here means balanced in-URL
  // groups like `a(b)` survive while wrapper parens are never captured.
  // (Defined as a source string so the three literals stay readable.)
  var URL_TAIL = '[^\\s<>"\'`{}|\\\\^[\\])]';

  // Scheme-bearing match. Only http/https are ultimately accepted.
  var RE_SCHEME = new RegExp('\\bhttps?://' + URL_TAIL + '{3,}', 'gi');

  // www.-prefixed, scheme-less.
  var RE_WWW = new RegExp(
    '\\bwww\\.[a-z0-9][a-z0-9\\-.]{1,250}\\.[a-z]{2,24}(?::\\d{1,5})?(?:/' + URL_TAIL + '*)?',
    'gi'
  );

  // Bare host[:port][/path]. The {2,24} suffix is greedy so multi-char TLDs
  // win over their own last two characters.
  var RE_BARE = new RegExp(
    '\\b(?:[a-z0-9](?:[a-z0-9\\-]{0,61}[a-z0-9])?\\.)+[a-z]{2,24}(?::\\d{1,5})?(?:/' + URL_TAIL + '*)?',
    'gi'
  );

  // Tokens that look like credentials rather than URLs — never treat as hosts.
  var RE_HEXISH = /^[A-Za-z0-9_\-]{24,}$/;
  var RE_JWTISH = /^[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}$/;
  var RE_HOSTNAME = /^[a-z0-9.\-]+$/i;

  /**
   * Schemes that must never be re-interpreted as a bare http(s) host.
   * `ftp://example.com/f` would otherwise be reported as `example.com/f`, and
   * `file:///etc/passwd` as the host `etc`.
   */
  var KNOWN_SCHEMES = {};
  (function () {
    var list = (
      'http https ftp ftps sftp file ws wss mailto tel sms callto data javascript vbscript ' +
      'about chrome chrome-extension edge moz-extension blob view-source feed webcal magnet ' +
      'bitcoin ipfs ipns gopher ssh git svn nntp news rtsp rtmp mms irc ircs xmpp sip sips ' +
      'ldap ldaps dict imap pop smtp dns tftp'
    ).split(' ');
    for (var i = 0; i < list.length; i++) KNOWN_SCHEMES[list[i]] = 1;
  })();

  // ------------------------------------------------------------------ //
  // Small utilities
  // ------------------------------------------------------------------ //

  /** True when `v` is a non-null, non-array object. */
  function isPlainObject(v) {
    return typeof v === 'object' && v !== null && !Array.isArray(v);
  }

  /**
   * Strip characters that are invisible or that can be used to smuggle
   * directionality past a human reviewer (mirrors Rust strip_dangerous).
   */
  function stripDangerous(text) {
    if (typeof text !== 'string' || text.length === 0) return '';
    var out = '';
    for (var i = 0; i < text.length; i++) {
      var cp = text.charCodeAt(i);
      if (
        cp <= 0x08 ||
        cp === 0x0b ||
        cp === 0x0c ||
        (cp >= 0x0e && cp <= 0x1f) ||
        cp === 0x7f ||
        (cp >= 0x200b && cp <= 0x200f) ||
        (cp >= 0x202a && cp <= 0x202e) ||
        (cp >= 0x2066 && cp <= 0x2069) ||
        cp === 0xfeff
      ) {
        continue;
      }
      out += text[i];
    }
    return out;
  }

  /** True when `host` is a syntactically valid DNS-ish hostname. */
  function isHostnameish(host) {
    if (typeof host !== 'string' || host.length === 0 || host.length > 253) return false;
    if (!RE_HOSTNAME.test(host)) return false;
    if (host.indexOf('..') !== -1) return false;
    var labels = host.split('.');
    for (var i = 0; i < labels.length; i++) {
      var label = labels[i];
      if (label.length === 0 || label.length > 63) return false;
      if (label.charAt(0) === '-' || label.charAt(label.length - 1) === '-') return false;
    }
    return true;
  }

  /** Extract the path portion (or '' when there is none). */
  function pathOf(candidate) {
    var slash = candidate.indexOf('/');
    return slash === -1 ? '' : candidate.slice(slash);
  }

  /** Extract the authority (host[:port]) portion of a scheme-less candidate. */
  function authorityOf(candidate) {
    var rest = candidate;
    var scheme = rest.indexOf('://');
    if (scheme !== -1) rest = rest.slice(scheme + 3);
    var cut = rest.length;
    var slash = rest.indexOf('/');
    if (slash !== -1 && slash < cut) cut = slash;
    var q = rest.indexOf('?');
    if (q !== -1 && q < cut) cut = q;
    var h = rest.indexOf('#');
    if (h !== -1 && h < cut) cut = h;
    return rest.slice(0, cut);
  }

  /** Lower-cased host of an absolute URL, or '' when unparseable. */
  function hostOf(url) {
    if (typeof url !== 'string' || url.length === 0) return '';
    try {
      return new URL(url).hostname.replace(/\.+$/, '').toLowerCase();
    } catch (e) {
      return '';
    }
  }

  /** True only for http/https URLs with a host (FR-BX-12 / FR-NM-02). */
  function isHttpUrl(url) {
    if (typeof url !== 'string' || url.length < 8 || url.length > MAX_URL_LEN) return false;
    var lower = url.toLowerCase();
    if (lower.slice(0, 7) !== 'http://' && lower.slice(0, 8) !== 'https://') return false;
    return hostOf(url) !== '';
  }

  /** Clamp a string to a maximum length. */
  function clamp(str, max) {
    if (typeof str !== 'string') return '';
    return str.length > max ? str.slice(0, max) : str;
  }

  // ------------------------------------------------------------------ //
  // Candidate hygiene
  // ------------------------------------------------------------------ //

  /**
   * Trim prose punctuation off the tail and balance parentheses/brackets.
   * Mirrors rust/src/urlutil.rs::trim_trailing.
   */
  function trimTrailing(candidate) {
    var url = candidate;
    var pairs = [
      ['(', ')'],
      ['[', ']'],
      ['{', '}']
    ];
    for (var guard = 0; guard < 512; guard++) {
      var next = url.replace(/[.,;:!?'"*>_]+$/, '');
      if (next !== url) {
        url = next;
        if (url.length === 0) return '';
        continue;
      }
      var changed = false;
      for (var i = 0; i < pairs.length; i++) {
        var open = pairs[i][0];
        var close = pairs[i][1];
        if (url.charAt(url.length - 1) !== close) continue;
        var closed = 0;
        var opened = 0;
        for (var j = 0; j < url.length; j++) {
          if (url.charAt(j) === close) closed++;
          else if (url.charAt(j) === open) opened++;
        }
        if (closed > opened) {
          url = url.slice(0, -1);
          changed = true;
        }
      }
      if (!changed) return url;
      if (url.length === 0) return '';
    }
    return url;
  }

  /**
   * Reject a candidate that is really a slice of something larger.
   *
   * The regexes are deliberately permissive, so two false-positive families
   * survive the match and must be rejected here:
   *
   *   - non-http schemes. `ftp://example.com/f` matches the bare-host pattern
   *     starting at `example.com`; the extractor only speaks http(s).
   *   - email addresses. `bob@example.com` matches the bare-host pattern
   *     starting after the `@`; an address is not a link.
   *
   * `text` is the full scanned input and `start` the match offset.
   */
  function isEmbeddedFragment(text, start, candidate) {
    var before = start > 0 ? text.charAt(start - 1) : '';
    var after = text.charAt(start + candidate.length);
    // "scheme:" immediately before means the match is that scheme's payload,
    // e.g. the `example.com/f` inside `ftp://example.com/f` or the `alert(1)`
    // inside `javascript:...`. Only real scheme names count: a prose colon
    // ("see: example.com") leaves the bare host valid.
    if (before === ':') {
      var head = text.slice(0, start - 1);
      // `head` ends right after the scheme name (minus the colon we consumed).
      var token = head.match(/[A-Za-z][A-Za-z0-9+.\-]*$/);
      if (token && KNOWN_SCHEMES[token[0].toLowerCase()] === 1) return true;
    }
    // "scheme://" immediately before is the same situation, reached when the
    // regex engine resumes past the colon (head still carries the colon).
    if (before === '/' && text.charAt(start - 2) === '/') {
      var head2 = text.slice(0, start - 2).replace(/:$/, '');
      var scheme = head2.match(/[A-Za-z][A-Za-z0-9+.\-]*$/);
      if (scheme && KNOWN_SCHEMES[scheme[0].toLowerCase()] === 1) return true;
    }
    // "word:" immediately after means the match is the scheme name itself,
    // e.g. the bare regex matching `ftp` in `ftp://…`.
    if (after === ':') return true;
    // e-mail: an address at-sign binds the host to a local part.
    if (before === '@' || after === '@') return true;
    return false;
  }

  /** Decide whether a bare (schemeless) match is a domain rather than a file. */
  function plausibleBare(candidate) {
    var core = authorityOf(candidate);
    var path = pathOf(candidate);
    if (core.length === 0) return false;
    var userinfo = '';
    var at = core.lastIndexOf('@');
    if (at !== -1) {
      userinfo = core.slice(0, at);
      core = core.slice(at + 1);
    }

    var host = core;
    var port = '';
    var colon = core.lastIndexOf(':');
    if (colon !== -1) {
      var maybe = core.slice(colon + 1);
      if (maybe.length > 0 && /^\d{1,5}$/.test(maybe)) {
        host = core.slice(0, colon);
        port = maybe;
      }
    }

    if (!isHostnameish(host)) return false;

    var labels = host.split('.');
    if (labels.length < 2) return false;
    var tld = labels[labels.length - 1].toLowerCase();

    // A credential-looking token is never a host.
    if (RE_HEXISH.test(host) || RE_JWTISH.test(host)) return false;

    var hasStructure = path.length > 0 || port.length > 0 || userinfo.length > 0;

    if (Object.prototype.hasOwnProperty.call(FILE_EXT_TLDS, tld)) {
      // `.py`, `.rs`, `.sh`, `.pl`, `.md` — need corroborating structure.
      return hasStructure;
    }
    if (COMMON_TLDS[tld] === 1) return true;
    // Unknown TLD: require structural evidence that this really is a URL.
    return hasStructure;
  }

  // ------------------------------------------------------------------ //
  // Public extractor
  // ------------------------------------------------------------------ //

  /**
   * Balance (possibly nested) trailing groups.
   *
   * The URL character class deliberately excludes `)`, `]` and `}`, so a match
   * never ends inside a group and any balanced in-URL group survives intact.
   * What can still happen is a *surplus* close — `.../x(a))` where the last
   * paren belongs to the surrounding prose — or an unbalanced one from a
   * truncated candidate. Strip only closes that have no open partner.
   *
   * Never throws; always terminates.
   */
  function balanceParens(candidate) {
    var url = candidate;
    var pairs = [
      ['(', ')'],
      ['[', ']'],
      ['{', '}']
    ];
    for (var guard = 0; guard < 64 && url.length > 0; guard++) {
      var last = url.charAt(url.length - 1);
      var stripped = false;
      for (var i = 0; i < pairs.length; i++) {
        var open = pairs[i][0];
        var close = pairs[i][1];
        if (last !== close) continue;
        var opens = 0;
        var closes = 0;
        for (var j = 0; j < url.length; j++) {
          if (url.charAt(j) === open) opens++;
          else if (url.charAt(j) === close) closes++;
        }
        if (closes > opens) {
          url = url.slice(0, -1);
          stripped = true;
        }
        break;
      }
      if (!stripped) break;
    }
    return url;
  }

  /**
   * Re-attach a closing bracket that the character class excluded but that
   * genuinely closes a group opened inside the URL.
   *
   * `https://example.com/a(b)` is a real URL; `(see https://example.com/a(b))`
   * is a URL wrapped in prose. Both stop the regex at the same place, so the
   * decision is made by parenthesis accounting: absorb the excluded `)` only
   * when the candidate already contains at least one unbalanced `(`.
   *
   * @param {string} text full scanned input
   * @param {number} start offset of the candidate in `text`
   * @param {string} url candidate, already trimmed and balanced
   * @returns {string}
   */
  function absorbClosingGroup(text, start, url) {
    var pairs = [
      ['(', ')'],
      ['[', ']'],
      ['{', '}']
    ];
    if (url.length === 0) return url;
    var next = text.charAt(start + url.length);
    for (var i = 0; i < pairs.length; i++) {
      var open = pairs[i][0];
      var close = pairs[i][1];
      if (next !== close) continue;
      if (url.indexOf(open) === -1) return url;
      var opens = 0;
      var closes = 0;
      for (var j = 0; j < url.length; j++) {
        if (url.charAt(j) === open) opens++;
        else if (url.charAt(j) === close) closes++;
      }
      if (opens > closes) return url + close;
      return url;
    }
    return url;
  }

  /**
   * Return distinct, order-preserving http(s) URLs found in `text`.
   *
   * Tolerates scheme-less forms (`example.com/path`, `www.example.com`).
   * Rejects bare filenames such as `setup.py` / `main.rs` / `config.toml`.
   * Trims trailing prose punctuation and balances parentheses.
   * Never throws; never performs I/O.
   *
   * @param {string} text
   * @param {{max?: number, deadline?: number}} [opts] `max` caps the number of
   *   returned URLs; `deadline` is a performance.now()/Date.now() timestamp
   *   after which the scan stops early (SRS FR-BX-06 CPU budget).
   * @returns {string[]}
   */
  function extractUrls(text, opts) {
    if (typeof text !== 'string' || text.length === 0) return [];
    var options = opts || {};
    var max = typeof options.max === 'number' && options.max > 0 ? options.max : MAX_URLS_PER_EVENT;
    var deadline = typeof options.deadline === 'number' ? options.deadline : 0;

    // 4 MiB of text is already far beyond any legitimate request body field.
    var input = text.length > 4 * 1024 * 1024 ? text.slice(0, 4 * 1024 * 1024) : text;
    input = stripDangerous(input);
    if (input.length === 0) return [];

    var spans = [];
    var patterns = [
      [RE_SCHEME, false],
      [RE_WWW, false],
      [RE_BARE, true]
    ];

    for (var p = 0; p < patterns.length; p++) {
      var re = patterns[p][0];
      var bare = patterns[p][1];
      re.lastIndex = 0;
      var match;
      var scanned = 0;
      while ((match = re.exec(input)) !== null) {
        if (deadline && (scanned++ & 0x3ff) === 0 && Date.now() > deadline) break;
        if (match[0].length === 0) {
          re.lastIndex++;
          continue;
        }
        var raw = trimTrailing(match[0]);
        raw = balanceParens(raw);
        raw = absorbClosingGroup(input, match.index, raw);
        if (raw.length < 4 || raw.length > MAX_URL_LEN) continue;
        if (bare && (isEmbeddedFragment(input, match.index, raw) || !plausibleBare(raw))) continue;
        spans.push({ start: match.index, end: match.index + raw.length, raw: raw });
      }
    }

    // Prefer earlier, longer matches; drop overlaps.
    spans.sort(function (a, b) {
      if (a.start !== b.start) return a.start - b.start;
      return b.end - b.start - (a.end - a.start);
    });

    var out = [];
    var seen = {};
    var lastEnd = -1;
    for (var i = 0; i < spans.length; i++) {
      var span = spans[i];
      if (span.start < lastEnd) continue;
      lastEnd = span.end;
      var key = span.raw.toLowerCase().replace(/\/+$/, '');
      if (Object.prototype.hasOwnProperty.call(seen, key)) continue;
      seen[key] = 1;
      out.push(span.raw);
      if (out.length >= max) break;
    }
    return out;
  }

  /** Convenience: first extracted URL from `text`, or ''. */
  function firstUrl(text) {
    var urls = extractUrls(text, { max: 1 });
    return urls.length > 0 ? urls[0] : '';
  }

  // ------------------------------------------------------------------ //
  // Origin / host helpers
  // ------------------------------------------------------------------ //

  /** Origin of a page URL, capped; '' when unavailable or opaque. */
  function originOf(url) {
    if (typeof url !== 'string' || url.length === 0) return '';
    try {
      var origin = new URL(url).origin;
      if (!origin || origin === 'null') return '';
      return clamp(origin, MAX_ORIGIN_LEN);
    } catch (e) {
      return '';
    }
  }

  /** True when `host` matches (or is a subdomain of) an excluded entry. */
  function hostMatches(host, pattern) {
    if (typeof host !== 'string' || typeof pattern !== 'string') return false;
    var h = host.trim().toLowerCase().replace(/\.+$/, '');
    var e = pattern.trim().toLowerCase().replace(/\.+$/, '');
    if (h.length === 0 || e.length === 0) return false;
    if (h === e) return true;
    return h.length > e.length + 1 && h.slice(-(e.length + 1)) === '.' + e;
  }

  /** True when `url`'s host is on the exclusion list (FR-BX-12). */
  function isExcluded(url, excludedHosts) {
    if (!Array.isArray(excludedHosts) || excludedHosts.length === 0) return false;
    var host = hostOf(url);
    if (host.length === 0) return false;
    for (var i = 0; i < excludedHosts.length; i++) {
      if (hostMatches(host, excludedHosts[i])) return true;
    }
    return false;
  }

  // ------------------------------------------------------------------ //
  // Message construction (frozen wire shape — do not add fields)
  // ------------------------------------------------------------------ //

  var KINDS = {
    navigation: 1,
    request_body: 1,
    form_submit: 1,
    fetch: 1,
    xhr: 1,
    beacon: 1
  };

  /** True when `kind` is one of the six frozen wire kinds. */
  function isValidKind(kind) {
    return typeof kind === 'string' && KINDS[kind] === 1;
  }

  /**
   * Build the exact object handed to chrome.runtime.sendNativeMessage.
   * The Rust host validates this shape strictly; extra fields are forbidden.
   *
   * @returns {null|{v:number,kind:string,url:string,page_origin:string,tab_title:string,browser:string,ts:number}}
   */
  function buildNativeMessage(kind, url, pageOrigin, tabTitle) {
    if (!isValidKind(kind)) return null;
    if (typeof url !== 'string') return null;
    var trimmed = url.trim();
    if (trimmed.length === 0 || trimmed.length > MAX_URL_LEN) return null;
    if (!isHttpUrl(trimmed)) return null;
    return {
      v: WIRE_VERSION,
      kind: kind,
      url: trimmed,
      page_origin: clamp(typeof pageOrigin === 'string' ? pageOrigin : '', MAX_ORIGIN_LEN),
      tab_title: clamp(typeof tabTitle === 'string' ? tabTitle : '', MAX_TITLE_LEN),
      browser: 'chrome',
      ts: Date.now()
    };
  }

  /** Bytes of a base64-encoded string, without decoding it. */
  function base64Bytes(b64) {
    if (typeof b64 !== 'string' || b64.length === 0) return 0;
    var len = b64.length;
    var padding = 0;
    if (b64.charAt(len - 1) === '=') padding++;
    if (len > 1 && b64.charAt(len - 2) === '=') padding++;
    return Math.floor((len * 3) / 4) - padding;
  }

  /**
   * Upper bound on the decoded size of a webRequest raw body, computed from
   * the base64 length when the raw bytes are not directly materialised by the
   * browser (webRequest usually supplies bytes, but be defensive).
   */
  function rawPartBytes(part) {
    if (!isPlainObject(part)) return 0;
    try {
      if (part.bytes && typeof part.bytes.byteLength === 'number') return part.bytes.byteLength;
    } catch (e) {
      /* fall through to base64 estimate */
    }
    return base64Bytes(part.base64);
  }

  // ------------------------------------------------------------------ //
  // Request-body decoding (pure inputs only: strings / base64 / form maps)
  // ------------------------------------------------------------------ //

  /**
   * Pull URL-looking strings out of a webRequest formData map.
   * Values are already decoded strings; we never look at header values.
   *
   * @param {Object} formData
   * @returns {string}
   */
  function textFromFormData(formData) {
    if (!isPlainObject(formData)) return '';
    var parts = [];
    var total = 0;
    var names = Object.keys(formData);
    for (var i = 0; i < names.length && i < 128; i++) {
      var value = formData[names[i]];
      if (typeof value === 'string') {
        if (value.length > MAX_BODY_BYTES) return parts.join('\n');
        parts.push(value);
        total += value.length;
      } else if (Array.isArray(value)) {
        for (var j = 0; j < value.length && j < 64; j++) {
          if (typeof value[j] !== 'string') continue;
          if (value[j].length > MAX_BODY_BYTES) return parts.join('\n');
          parts.push(value[j]);
          total += value[j].length;
        }
      }
      if (total > MAX_BODY_BYTES) break;
    }
    return parts.join('\n');
  }

  /**
   * Decode a single webRequest raw body chunk into text, or '' when the
   * chunk is binary, too large, or otherwise not worth scanning.
   *
   * @param {{bytes?: ArrayBuffer, file?: string}} part
   * @param {number} budgetBytes remaining byte budget for this request
   * @returns {string}
   */
  function textFromRawPart(part, budgetBytes) {
    if (!isPlainObject(part)) return '';
    if (typeof part.file === 'string' && part.file.length > 0) return '';
    var bytes = part.bytes;
    if (!bytes) return '';
    var length = 0;
    try {
      length = typeof bytes.byteLength === 'number' ? bytes.byteLength : 0;
    } catch (e) {
      return '';
    }
    if (length <= 0 || length > budgetBytes) return '';
    var view;
    try {
      view = new Uint8Array(bytes);
    } catch (e) {
      return '';
    }
    // Skip content that is obviously binary (e.g. protobuf, multipart files).
    var sample = Math.min(length, 512);
    for (var i = 0; i < sample; i++) {
      if (view[i] === 0) return '';
    }
    var text = '';
    try {
      text = new TextDecoder('utf-8', { fatal: false }).decode(view);
    } catch (e) {
      return '';
    }
    return text;
  }

  /** Compose the text to scan for a webRequest details object, or ''. */
  function bodyTextFromRequestDetails(details) {
    if (!isPlainObject(details)) return '';
    var body = details.requestBody;
    if (!isPlainObject(body)) return '';
    var text = textFromFormData(body.formData);
    if (text.length > 0) return text;
    if (Array.isArray(body.raw)) {
      var budget = MAX_BODY_BYTES;
      var chunks = [];
      for (var i = 0; i < body.raw.length && i < 64; i++) {
        var chunk = textFromRawPart(body.raw[i], budget);
        if (chunk.length === 0) continue;
        budget -= chunk.length;
        chunks.push(chunk);
        if (budget <= 0) break;
      }
      return chunks.join('\n');
    }
    return '';
  }

  /**
   * Decide whether body scanning is worth the CPU at all (FR-BX-06).
   * Returns false once the aggregate body exceeds the 256 KiB budget, so the
   * worker never walks a multi-megabyte payload looking for URLs.
   */
  function shouldScanBody(details) {
    if (!isPlainObject(details) || !isPlainObject(details.requestBody)) return false;
    var body = details.requestBody;
    if (isPlainObject(body.formData)) return true;
    if (!Array.isArray(body.raw)) return false;
    var total = 0;
    for (var i = 0; i < body.raw.length; i++) {
      total += rawPartBytes(body.raw[i]);
      if (total > MAX_BODY_BYTES) return false;
    }
    return total > 0;
  }

  // ------------------------------------------------------------------ //
  // Text variants of the above (used by the MAIN-world content script)
  // ------------------------------------------------------------------ //

  /**
   * Flatten an arbitrary body value (string, URLSearchParams, FormData,
   * plain object, ArrayBuffer/TypedArray) into scannable text.
   * Never consumes streams; returns '' for anything opaque.
   */
  function bodyTextFromValue(value, depth) {
    var level = typeof depth === 'number' ? depth : 0;
    if (level > 3 || value === null || value === undefined) return '';
    var t = typeof value;
    if (t === 'string') return value.length > MAX_BODY_BYTES ? value.slice(0, MAX_BODY_BYTES) : value;
    if (t === 'number' || t === 'boolean') return String(value);
    if (t !== 'object') return '';

    // URLSearchParams
    if (typeof URLSearchParams !== 'undefined' && value instanceof URLSearchParams) {
      return clampText(value.toString());
    }
    // FormData (page realm)
    if (typeof FormData !== 'undefined' && value instanceof FormData) {
      var parts = [];
      var total = 0;
      try {
        var iter = value.entries();
        var step = iter.next();
        var guard = 0;
        while (!step.done && guard < 64) {
          guard++;
          var pair = step.value;
          if (pair && typeof pair[1] === 'string') {
            parts.push(pair[1]);
            total += pair[1].length;
          }
          if (total > MAX_BODY_BYTES) break;
          step = iter.next();
        }
      } catch (e) {
        return parts.join('\n');
      }
      return parts.join('\n');
    }
    // ArrayBuffer / typed arrays — skip binary.
    if (typeof ArrayBuffer !== 'undefined' && (value instanceof ArrayBuffer || ArrayBuffer.isView(value))) {
      try {
        var view = value instanceof ArrayBuffer ? new Uint8Array(value) : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
        if (view.byteLength > MAX_BODY_BYTES) return '';
        for (var i = 0; i < Math.min(view.byteLength, 256); i++) {
          if (view[i] === 0) return '';
        }
        return new TextDecoder('utf-8', { fatal: false }).decode(view);
      } catch (e) {
        return '';
      }
    }
    if (Array.isArray(value)) {
      var chunks = [];
      for (var k = 0; k < value.length && k < 32; k++) {
        var piece = bodyTextFromValue(value[k], level + 1);
        if (piece.length > 0) chunks.push(piece);
      }
      return chunks.join('\n');
    }
    // Plain object — scan values of own enumerable keys (JSON-ish bodies).
    var out = [];
    var count = 0;
    try {
      var keys = Object.keys(value);
      for (var n = 0; n < keys.length && n < 128; n++) {
        var v = value[keys[n]];
        if (typeof v === 'function') continue;
        var sub = bodyTextFromValue(v, level + 1);
        if (sub.length > 0) out.push(sub);
        count += sub.length;
        if (count > MAX_BODY_BYTES) break;
      }
    } catch (e) {
      return out.join('\n');
    }
    return out.join('\n');
  }

  /** Clamp a text blob to the body-scanning budget. */
  function clampText(text) {
    if (typeof text !== 'string') return '';
    return text.length > MAX_BODY_BYTES ? text.slice(0, MAX_BODY_BYTES) : text;
  }

  /** Flatten a form element's field values into scannable text (FR-BX-04). */
  function bodyTextFromForm(form) {
    if (!form || typeof form.elements === 'undefined') return '';
    var parts = [];
    var total = 0;
    var elements;
    try {
      elements = form.elements;
    } catch (e) {
      return '';
    }
    var length = 0;
    try {
      length = elements.length || 0;
    } catch (e) {
      return '';
    }
    for (var i = 0; i < length && i < 256; i++) {
      var el = elements[i];
      if (!el || el.disabled) continue;
      var tag = String(el.tagName || '').toLowerCase();
      if (tag === 'file' || tag === 'password' || tag === 'hidden') continue;
      if (el.type === 'file' || el.type === 'password' || el.type === 'hidden') continue;
      var value = '';
      try {
        value = typeof el.value === 'string' ? el.value : '';
      } catch (e) {
        continue;
      }
      if (value.length === 0) continue;
      parts.push(value);
      total += value.length;
      if (total > MAX_BODY_BYTES) break;
    }
    return parts.join('\n');
  }

  // ------------------------------------------------------------------ //
  // Export
  // ------------------------------------------------------------------ //

  return {
    // constants
    NATIVE_HOST: NATIVE_HOST,
    WIRE_VERSION: WIRE_VERSION,
    MAX_URL_LEN: MAX_URL_LEN,
    MAX_BODY_BYTES: MAX_BODY_BYTES,
    BUDGET_MS: BUDGET_MS,
    MAX_URLS_PER_EVENT: MAX_URLS_PER_EVENT,
    MAX_TITLE_LEN: MAX_TITLE_LEN,
    MAX_ORIGIN_LEN: MAX_ORIGIN_LEN,
    KEYS: KEYS,
    DEFAULT_OBSERVE: DEFAULT_OBSERVE,
    FILE_EXT_TLDS: FILE_EXT_TLDS,
    COMMON_TLDS: COMMON_TLDS,
    // extractor
    extractUrls: extractUrls,
    firstUrl: firstUrl,
    trimTrailing: trimTrailing,
    plausibleBare: plausibleBare,
    stripDangerous: stripDangerous,
    // url helpers
    isHttpUrl: isHttpUrl,
    hostOf: hostOf,
    originOf: originOf,
    isHostnameish: isHostnameish,
    hostMatches: hostMatches,
    isExcluded: isExcluded,
    clamp: clamp,
    isPlainObject: isPlainObject,
    // wire
    isValidKind: isValidKind,
    buildNativeMessage: buildNativeMessage,
    // body decoding
    bodyTextFromRequestDetails: bodyTextFromRequestDetails,
    textFromFormData: textFromFormData,
    textFromRawPart: textFromRawPart,
    bodyTextFromValue: bodyTextFromValue,
    bodyTextFromForm: bodyTextFromForm,
    shouldScanBody: shouldScanBody,
    base64Bytes: base64Bytes
  };
})();

// Attach to every plausible global. This file is loaded three ways:
//   - importScripts() in the service worker  -> `self`
//   - <script src> in an extension page      -> `window` (also `globalThis`)
//   - a <script> injected into the page's MAIN world by content.js, where the
//     global is the page's `window` object. That realm is reached through
//     `globalThis`/`window`/`self`; the IIFE's own `this` is NOT the global, so
//     relying on it alone would silently leave `window.WARDEN` undefined and
//     the MAIN-world hooks would capture nothing.
(function (root) {
  if (!root) return;
  root.WARDEN = WARDEN;
})(
  typeof globalThis !== 'undefined'
    ? globalThis
    : typeof self !== 'undefined'
      ? self
      : typeof window !== 'undefined'
        ? window
        : typeof this !== 'undefined'
          ? this
          : null
);
