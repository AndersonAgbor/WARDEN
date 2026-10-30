/* WARDEN browser capture channel — site blocking logic (shared, pure).
 *
 * MV3 removed the blocking webRequest API, so enforcement happens through
 * declarativeNetRequest (DNR) dynamic rules: a WARDEN page redirect for
 * top-level navigation and a block rule for embedded/resource requests per
 * domain, anchored with the DNR domain form `||domain^`. This file only
 * *builds* and *decides* — it never calls `chrome.*` and never touches the DOM,
 * so every function here is exercised directly by dev/test-blocklist.js.
 *
 * Loaded alongside common.js:
 *   - the MV3 service worker, via importScripts('common.js', 'blocklist.js')
 *   - the options page, via <script src="blocklist.js">, for live validation
 *
 * Classic-script compatible on purpose: no `import`, no `export`, no DOM, no
 * top-level await. Nothing here performs a network request.
 *
 * Scope: these rules are enforced by this browser for this profile only. They
 * do not filter, block, or even see the traffic of any other application.
 */

/* eslint-disable no-var */
var WARDEN_BLOCK = (function () {
  'use strict';

  // ------------------------------------------------------------------ //
  // Constants
  // ------------------------------------------------------------------ //

  /**
   * Chrome's guaranteed ceiling for the extension's dynamic rules. The cap is
   * applied twice: to the domain list itself, and to the generated rule set.
   */
  var MAX_RULES = 5000;

  /**
   * Rule ids below this are left untouched. DNR ids are per-extension and
   * share their namespace with any future static rule sets, so allocation
   * starts above the reserved low range and stops at MAX_RULE_ID.
   */
  var MIN_RULE_ID = 1000;
  var MAX_RULE_ID = MAX_RULES - 1;

  /** Top-level navigation redirects to the bundled WARDEN interstitial. */
  var REDIRECT_PRIORITY = 2;
  /** Embedded frames and resources remain hard-blocked. */
  var BLOCK_PRIORITY = 1;

  /**
   * Request types blocked outright. Top-level navigation is handled by the
   * branded interstitial; subframes and other requests stop a blocked host
   * from serving assets, XHR, media or websockets into a page that
   * embeds it. These are the DNR ResourceType enum values.
   */
  var BLOCKED_RESOURCE_TYPES = [
    'sub_frame',
    'stylesheet',
    'script',
    'image',
    'font',
    'object',
    'xmlhttprequest',
    'ping',
    'csp_report',
    'media',
    'websocket',
    'webtransport',
    'webbundle',
    'other'
  ];

  /**
   * Built-in starting set: ~15 unambiguous adult domains the user can extend
   * from the options page. Deliberately short — this is a starting point, not
   * an attempt at an exhaustive list, and it is only ever applied while the
   * user has turned blocking on.
   */
  var DEFAULT_BLOCKLIST = [
    'pornhub.com',
    'xvideos.com',
    'xnxx.com',
    'xhamster.com',
    'redtube.com',
    'youporn.com',
    'brazzers.com',
    'chaturbate.com',
    'livejasmin.com',
    'onlyfans.com',
    'stripchat.com',
    'cam4.com',
    'motherless.com',
    'spankbang.com',
    'eporner.com'
  ];

  /** Upper bound on entries examined from one pasted list (UI safety). */
  var MAX_SCAN_ENTRIES = 20000;

  /** Upper bound on the invalid entries reported back to the UI. */
  var MAX_REPORTED_INVALID = 100;

  // Plain ASCII DNS label: starts and ends alphanumeric, hyphens only inside.
  var RE_LABEL = /^[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?$/;
  var RE_TLD = /^[a-z][a-z0-9\-]*$/;
  var RE_SCHEME = /^[a-z][a-z0-9+.\-]*$/i;
  var RE_PORT = /^\d{1,5}$/;
  var RE_IPV4_PART = /^\d{1,3}$/;

  // ------------------------------------------------------------------ //
  // Hostname primitives
  // ------------------------------------------------------------------ //

  /** True for a dotted-quad IPv4 literal such as 127.0.0.1. */
  function isIpv4Literal(host) {
    var parts = host.split('.');
    if (parts.length !== 4) return false;
    for (var i = 0; i < 4; i++) {
      if (!RE_IPV4_PART.test(parts[i])) return false;
      if (parseInt(parts[i], 10) > 255) return false;
    }
    return true;
  }

  /**
   * True when `host` is a plain, lowercase, ASCII, registrable-looking
   * hostname: at least two labels, no empty/over-long labels, no leading or
   * trailing hyphen, and an alphabetic TLD of two or more characters.
   *
   * IP literals are rejected on purpose: a DNR `||1.2.3.4^` rule is at best
   * useless and at worst blocks an unrelated endpoint, and an IPv6 literal
   * cannot be expressed in the `||host^` form at all.
   */
  function isPlainHostname(host) {
    if (typeof host !== 'string') return false;
    if (host.length < 4 || host.length > 253) return false;
    if (host.indexOf('.') === -1 || host.indexOf('..') !== -1) return false;
    var labels = host.split('.');
    if (labels.length < 2) return false;
    for (var i = 0; i < labels.length; i++) {
      var label = labels[i];
      if (label.length === 0 || label.length > 63) return false;
      if (!RE_LABEL.test(label)) return false;
    }
    var tld = labels[labels.length - 1];
    if (tld.length < 2 || !RE_TLD.test(tld)) return false;
    if (isIpv4Literal(host)) return false;
    return true;
  }

  /** True when `a` is `b` or a subdomain of `b`. */
  function hostCovers(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    if (a === b) return true;
    return a.length > b.length + 1 && a.slice(-(b.length + 1)) === '.' + b;
  }

  // ------------------------------------------------------------------ //
  // normalizeDomain
  // ------------------------------------------------------------------ //

  /**
   * Reduce an arbitrary user or agent string to a plain domain, or null.
   *
   * "https://Sub.Example.COM/path" -> "sub.example.com"
   *
   * Scheme, userinfo, port, path, query and fragment are stripped; the result
   * is lowercased, leading dots and a leading "www." are removed, and anything
   * that is not a plain hostname (empty, prose, an IP literal, a single label,
   * Unicode) is rejected with null.
   *
   * Note on subdomains: only "www." is stripped. Other subdomains are kept
   * deliberately, so that blocking `mail.example.com` never silently widens
   * into a block of everything under `example.com`. DNR's `||domain^` anchor
   * still matches subdomains of whatever is stored, so a stored
   * `example.com` blocks `mail.example.com` as well.
   */
  function normalizeDomain(input) {
    if (typeof input !== 'string') return null;
    var value = input.trim();
    if (value.length === 0 || value.length > 1024) return null;

    // Drop "scheme://". A colon without "//" is a port, handled below.
    var hadScheme = false;
    var schemeAt = value.indexOf('://');
    if (schemeAt !== -1) {
      if (!RE_SCHEME.test(value.slice(0, schemeAt))) return null;
      value = value.slice(schemeAt + 3);
      hadScheme = true;
    }

    // The authority ends at the first path, query or fragment delimiter.
    var end = value.length;
    var cuts = ['/', '?', '#'];
    for (var i = 0; i < cuts.length; i++) {
      var at = value.indexOf(cuts[i]);
      if (at !== -1 && at < end) end = at;
    }
    value = value.slice(0, end);

    // Drop userinfo ("user:pass@host"). Without a scheme the prefix is
    // ambiguous — "mailto:someone@example.com" is a mail address, not a host —
    // so credentials are only accepted when "://" already proved this is a URL.
    var at2 = value.lastIndexOf('@');
    if (at2 !== -1) {
      var userinfo = value.slice(0, at2);
      if (!hadScheme && userinfo.indexOf(':') !== -1) return null;
      value = value.slice(at2 + 1);
    }

    // An IPv6 literal cannot be expressed as a `||domain^` rule.
    if (value.indexOf('[') !== -1 || value.indexOf(']') !== -1) return null;

    // Drop a trailing ":port"; a colon that is not followed by digits means
    // this was never a hostname (e.g. "mailto:someone").
    var colon = value.lastIndexOf(':');
    if (colon !== -1) {
      if (!RE_PORT.test(value.slice(colon + 1))) return null;
      value = value.slice(0, colon);
    }

    value = value.toLowerCase();
    value = value.replace(/^\.+/, '').replace(/\.+$/, '');
    // Strip exactly one leading "www." — but never when doing so would leave a
    // single label ("www.com" stays "www.com").
    if (value.slice(0, 4) === 'www.' && value.indexOf('.', 4) !== -1) value = value.slice(4);

    if (!isPlainHostname(value)) return null;
    return value;
  }

  // ------------------------------------------------------------------ //
  // List parsing
  // ------------------------------------------------------------------ //

  /**
   * Split a textarea string (or an array) into validated, deduped domains.
   *
   * Entries may be separated by newlines or commas. Blank entries are ignored;
   * entries that do not normalise are reported as `invalid` so the options page
   * can show exactly what it dropped instead of silently discarding input.
   *
   * @param {string|string[]} value
   * @returns {{valid: string[], invalid: string[]}}
   */
  function parseList(value) {
    var raw;
    if (Array.isArray(value)) raw = value;
    else if (typeof value === 'string') raw = value.split(/[\r\n,]+/);
    else return { valid: [], invalid: [] };

    var limit = Math.min(raw.length, MAX_SCAN_ENTRIES);
    var valid = [];
    var invalid = [];
    var seen = {};
    for (var i = 0; i < limit; i++) {
      var entry = raw[i];
      if (typeof entry !== 'string') continue;
      var text = entry.trim();
      if (text.length === 0) continue;
      var domain = normalizeDomain(text);
      if (domain === null) {
        if (invalid.length < MAX_REPORTED_INVALID) invalid.push(text);
        continue;
      }
      if (Object.prototype.hasOwnProperty.call(seen, domain)) continue;
      seen[domain] = 1;
      valid.push(domain);
      if (valid.length >= MAX_RULES) break;
    }
    return { valid: valid, invalid: invalid };
  }

  // ------------------------------------------------------------------ //
  // Merging and exemptions
  // ------------------------------------------------------------------ //

  /**
   * Union of the given domain lists, normalised, deduped and capped.
   *
   * Sources are applied in argument order; later sources win on conflict,
   * which means a later copy moves an entry to the end of the result (the
   * list itself is a union, so precedence only affects ordering).
   *
   * @param {...(string[]|undefined)} lists
   * @returns {string[]}
   */
  function mergeDomains() {
    var out = [];
    var index = {};
    for (var s = 0; s < arguments.length; s++) {
      var list = arguments[s];
      if (!Array.isArray(list)) continue;
      for (var i = 0; i < list.length; i++) {
        var domain = normalizeDomain(list[i]);
        if (domain === null) continue;
        if (Object.prototype.hasOwnProperty.call(index, domain)) {
          var at = index[domain];
          out.splice(at, 1);
          for (var k = at; k < out.length; k++) index[out[k]] = k;
        }
        index[domain] = out.length;
        out.push(domain);
        if (out.length >= MAX_RULES) return out;
      }
    }
    return out;
  }

  /**
   * The effective built-in-applied list: agent domains, then the user's own
   * list, then the built-in defaults.
   *
   * @param {string[]} hostDomains domains supplied by the native agent
   * @param {string[]} customDomains domains the user typed
   * @returns {string[]}
   */
  function effectiveDomains(hostDomains, customDomains) {
    return mergeDomains(hostDomains, customDomains, DEFAULT_BLOCKLIST);
  }

  /**
   * Remove every blocked domain that overlaps a host the user exempted.
   *
   * The per-site opt-out must win: a DNR rule cannot carve a subdomain out of
   * a blocked parent, so a blocked domain that either covers or is covered by
   * an exempted host is dropped. That under-blocks rather than blocking
   * something the user explicitly exempted.
   *
   * @param {string[]} domains
   * @param {string[]} excludedHosts
   * @returns {string[]}
   */
  function filterExempt(domains, excludedHosts) {
    if (!Array.isArray(domains)) return [];
    var exempt = [];
    if (Array.isArray(excludedHosts)) {
      for (var i = 0; i < excludedHosts.length; i++) {
        var e = normalizeDomain(excludedHosts[i]);
        if (e !== null && exempt.indexOf(e) === -1) exempt.push(e);
      }
    }
    var out = [];
    for (var j = 0; j < domains.length; j++) {
      var d = normalizeDomain(domains[j]);
      if (d === null) continue;
      var skip = false;
      for (var k = 0; k < exempt.length; k++) {
        if (hostCovers(d, exempt[k]) || hostCovers(exempt[k], d)) {
          skip = true;
          break;
        }
      }
      if (!skip) out.push(d);
    }
    return out;
  }

  // ------------------------------------------------------------------ //
  // Decision + rule construction
  // ------------------------------------------------------------------ //

  /**
   * True when `host` is blocked by `domains`: an exact entry or a subdomain of
   * one. A lookalike is not a match — `notexample.com` does not match
   * `example.com`.
   *
   * @param {string} host
   * @param {string[]} domains
   * @returns {boolean}
   */
  function isBlocked(host, domains) {
    if (typeof host !== 'string' || !Array.isArray(domains)) return false;
    var h = normalizeDomain(host);
    if (h === null) return false;
    var limit = Math.min(domains.length, MAX_RULES);
    for (var i = 0; i < limit; i++) {
      var d = normalizeDomain(domains[i]);
      if (d === null) continue;
      if (hostCovers(h, d)) return true;
    }
    return false;
  }

  /**
   * Build the DNR rule set for a domain list. Each domain receives one rule
   * that redirects top-level navigation to the bundled WARDEN page and one
   * rule that blocks embedded frames and other resources.
   *
   * Ids are allocated from `startId` upward, clamped to the unreserved range
   * [MIN_RULE_ID, MAX_RULE_ID], and stop before `MAX_RULES` so Chrome's
   * dynamic-rule ceiling is never approached. Domains are normalised and
   * deduped here as well. The allocated ID range holds up to 2,000 pairs.
   *
   * @param {string[]} domains
   * @param {number} [startId]
   * @returns {Array<{id:number,priority:number,action:Object,condition:Object}>}
   */
  function buildRules(domains, startId) {
    var rules = [];
    if (!Array.isArray(domains)) return rules;
    var id = typeof startId === 'number' && isFinite(startId) ? Math.floor(startId) : MIN_RULE_ID;
    if (id < MIN_RULE_ID) id = MIN_RULE_ID;
    var seen = {};
    for (var i = 0; i < domains.length; i++) {
      if (id + 1 > MAX_RULE_ID || rules.length + 2 > MAX_RULES) break;
      var domain = normalizeDomain(domains[i]);
      if (domain === null) continue;
      if (Object.prototype.hasOwnProperty.call(seen, domain)) continue;
      seen[domain] = 1;
      rules.push({
        id: id,
        priority: REDIRECT_PRIORITY,
        action: { type: 'redirect', redirect: { extensionPath: '/blocked.html' } },
        condition: { urlFilter: '||' + domain + '^', resourceTypes: ['main_frame'] }
      });
      rules.push({
        id: id + 1,
        priority: BLOCK_PRIORITY,
        action: { type: 'block' },
        condition: { urlFilter: '||' + domain + '^', resourceTypes: BLOCKED_RESOURCE_TYPES.slice() }
      });
      id += 2;
    }
    return rules;
  }

  // ------------------------------------------------------------------ //
  // Export
  // ------------------------------------------------------------------ //

  return {
    // constants
    MAX_RULES: MAX_RULES,
    MIN_RULE_ID: MIN_RULE_ID,
    MAX_RULE_ID: MAX_RULE_ID,
    REDIRECT_PRIORITY: REDIRECT_PRIORITY,
    BLOCK_PRIORITY: BLOCK_PRIORITY,
    BLOCKED_RESOURCE_TYPES: BLOCKED_RESOURCE_TYPES,
    DEFAULT_BLOCKLIST: DEFAULT_BLOCKLIST,
    // pure logic
    normalizeDomain: normalizeDomain,
    isPlainHostname: isPlainHostname,
    hostCovers: hostCovers,
    parseList: parseList,
    mergeDomains: mergeDomains,
    effectiveDomains: effectiveDomains,
    filterExempt: filterExempt,
    isBlocked: isBlocked,
    buildRules: buildRules
  };
})();

// Attach to every plausible global, exactly like common.js: importScripts() in
// the service worker (`self`) and a <script src> in an extension page (`window`).
(function (root) {
  if (!root) return;
  root.WARDEN_BLOCK = WARDEN_BLOCK;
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
