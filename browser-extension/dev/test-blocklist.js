/* Harness for the shared blocking logic in blocklist.js.
 *
 * Dependency-free and browser-free: blocklist.js is pure (no DOM, no chrome),
 * so every rule it builds and every decision it takes is asserted directly.
 *
 * Usage: node browser-extension/dev/test-blocklist.js
 */
require(require('path').join(__dirname, '..', 'common.js'));
require(require('path').join(__dirname, '..', 'blocklist.js'));

const B = globalThis.WARDEN_BLOCK;

let pass = 0;
let fail = 0;
function check(name, cond, extra) {
  if (cond) {
    pass++;
    console.log('PASS  ' + name);
  } else {
    fail++;
    console.log('FAIL  ' + name + (extra !== undefined ? '  -> ' + JSON.stringify(extra) : ''));
  }
}

// ---------------------------------------------------------------- normalize --
const domainCases = [
  // [input, expected]
  ['https://Sub.Example.COM/path', 'sub.example.com'],
  ['https://www.Example.com/a?x=1#f', 'example.com'],
  ['https://example.com', 'example.com'],
  ['EXAMPLE.com.', 'example.com'],
  ['example.com:8443', 'example.com'],
  ['http://example.com:8080/x#frag', 'example.com'],
  ['user:pass@example.com', null], // credential-shaped, not a hostname
  ['https://user:pass@example.com:8443/x', 'example.com'],
  ['example.com/path/to/page', 'example.com'],
  ['mail.example.com', 'mail.example.com'], // subdomains are preserved
  ['foo.co.uk', 'foo.co.uk'],
  ['www.com', 'www.com'], // stripping "www." would leave a single label
  ['xn--80ak6aa92e.com', 'xn--80ak6aa92e.com'],
  ['"example.com"', null], // quotes are not part of a hostname
  ['', null],
  ['   ', null],
  ['not a domain', null],
  ['localhost', null],
  ['example', null],
  ['127.0.0.1', null], // IPv4 literals are rejected
  ['127.0.0.1:8080', null],
  ['http://[::1]/x', null], // IPv6 literals cannot be a ||domain^ rule
  ['-bad.example.com', null],
  ['bad-.example.com', null],
  ['a..b.com', null],
  ['https://', null],
  ['mailto:someone@example.com', null],
  ['例え.テスト', null], // non-ASCII must arrive as punycode
  [null, null],
  [42, null],
  ['example.com:notaport', null]
];
for (const [input, expected] of domainCases) {
  const got = B.normalizeDomain(input);
  check('normalizeDomain ' + JSON.stringify(input), got === expected, { got, expected });
}

// ------------------------------------------------------------------ parsing --
const parsed = B.parseList('a.com\n\nnot a domain\nb.com');
check('parseList: valid entries', JSON.stringify(parsed.valid) === JSON.stringify(['a.com', 'b.com']), parsed);
check('parseList: invalid entries reported', JSON.stringify(parsed.invalid) === JSON.stringify(['not a domain']), parsed);
check('parseList: normalises and dedupes', JSON.stringify(B.parseList(['https://www.A.com/x', 'A.com']).valid) === JSON.stringify(['a.com']));
check('parseList: non-string input', JSON.stringify(B.parseList(null)) === JSON.stringify({ valid: [], invalid: [] }));

// --------------------------------------------------------------- buildRules --
const one = B.buildRules(['example.com'], B.MIN_RULE_ID);
check('buildRules: one rule', one.length === 1, one.length);
check('buildRules: urlFilter is ||domain^', one.length === 1 && one[0].condition.urlFilter === '||example.com^', one[0] && one[0].condition);
check('buildRules: action is block', one.length === 1 && one[0].action.type === 'block', one[0] && one[0].action);
check('buildRules: id from startId', one.length === 1 && one[0].id === B.MIN_RULE_ID, one[0] && one[0].id);
check('buildRules: numeric priority', one.length === 1 && typeof one[0].priority === 'number', one[0] && one[0].priority);
check(
  'buildRules: covers main_frame + sub_frame',
  one.length === 1 &&
    one[0].condition.resourceTypes.indexOf('main_frame') !== -1 &&
    one[0].condition.resourceTypes.indexOf('sub_frame') !== -1,
  one[0] && one[0].condition.resourceTypes
);
check('buildRules: resourceTypes is a copy per rule', one.length === 1 && one[0].condition.resourceTypes !== B.RESOURCE_TYPES);

const two = B.buildRules(['a.com', 'b.com'], B.MIN_RULE_ID);
check('buildRules: unique ascending ids', JSON.stringify(two.map((r) => r.id)) === JSON.stringify([1000, 1001]), two.map((r) => r.id));

const clamped = B.buildRules(['a.com'], 5);
check('buildRules: skips the reserved range below 1000', clamped.length === 1 && clamped[0].id === 1000, clamped[0] && clamped[0].id);

const deduped = B.buildRules(['a.com', 'A.com', 'https://www.a.com/x', 'not a domain'], B.MIN_RULE_ID);
check('buildRules: dedupes and skips invalid', deduped.length === 1 && deduped[0].condition.urlFilter === '||a.com^', deduped);

const many = [];
for (let i = 0; i < 6000; i++) many.push('d' + i + '.example.com');
const capped = B.buildRules(many, B.MIN_RULE_ID);
check('buildRules: respects the cap', capped.length === B.MAX_RULES - B.MIN_RULE_ID, capped.length);
check('buildRules: stays under 5000', capped.every((r) => r.id <= B.MAX_RULE_ID) && B.MAX_RULE_ID === 4999, capped[capped.length - 1] && capped[capped.length - 1].id);
check('buildRules: non-array input', B.buildRules(null, 1000).length === 0);

// ----------------------------------------------------------------- isBlocked --
check('isBlocked: exact host', B.isBlocked('example.com', ['example.com']) === true);
check('isBlocked: subdomain of a blocked domain', B.isBlocked('mail.example.com', ['example.com']) === true);
check('isBlocked: lookalike does not match', B.isBlocked('notexample.com', ['example.com']) === false);
check('isBlocked: parent is not covered by a child', B.isBlocked('example.com', ['notexample.com']) === false);
check('isBlocked: empty list', B.isBlocked('example.com', []) === false);
check('isBlocked: empty host', B.isBlocked('', ['example.com']) === false);
check('isBlocked: accepts a full URL as the host', B.isBlocked('https://mail.example.com/x', ['example.com']) === true);
check('isBlocked: www is normalised on both sides', B.isBlocked('www.example.com', ['example.com']) === true && B.isBlocked('example.com', ['www.example.com']) === true);

// ------------------------------------------------- union / precedence merge --
check('merge: union in source order', JSON.stringify(B.mergeDomains(['a.com'], ['b.com'], ['c.com'])) === JSON.stringify(['a.com', 'b.com', 'c.com']));
check('merge: later source wins on conflict', JSON.stringify(B.mergeDomains(['a.com', 'b.com'], ['a.com'])) === JSON.stringify(['b.com', 'a.com']));
check('merge: overlapping sources are a union', JSON.stringify(B.mergeDomains(['a.com'], ['a.com', 'b.com'], ['b.com'])) === JSON.stringify(['a.com', 'b.com']));
check('merge: non-array sources ignored', JSON.stringify(B.mergeDomains(undefined, ['a.com'], null)) === JSON.stringify(['a.com']));
const mergedMany = [];
for (let i = 0; i < 6000; i++) mergedMany.push('d' + i + '.example.com');
check('merge: caps the list at MAX_RULES', B.mergeDomains(mergedMany).length === B.MAX_RULES, B.mergeDomains(mergedMany).length);

const effective = B.effectiveDomains(['agent.example'], ['mine.example']);
check(
  'effective: host + custom + defaults',
  effective.indexOf('agent.example') !== -1 &&
    effective.indexOf('mine.example') !== -1 &&
    effective.indexOf('pornhub.com') !== -1,
  effective
);
check(
  'effective: built-in overlap is deduped',
  effective.filter((d) => d === 'pornhub.com').length === 1 && B.effectiveDomains([], ['pornhub.com']).length === B.DEFAULT_BLOCKLIST.length,
  B.effectiveDomains([], ['pornhub.com']).length
);
check('effective: built-in list is short (~15)', B.DEFAULT_BLOCKLIST.length >= 10 && B.DEFAULT_BLOCKLIST.length <= 20, B.DEFAULT_BLOCKLIST.length);

// ------------------------------------------------------------------- exempt --
check('filterExempt: exempted domain removed', JSON.stringify(B.filterExempt(['example.com', 'other.com'], ['example.com'])) === JSON.stringify(['other.com']));
check('filterExempt: exempted subdomain removes the parent', JSON.stringify(B.filterExempt(['example.com'], ['mail.example.com'])) === JSON.stringify([]));
check('filterExempt: unrelated entries kept', JSON.stringify(B.filterExempt(['a.com', 'b.com'], ['c.com'])) === JSON.stringify(['a.com', 'b.com']));
check('filterExempt: no exclusions is a copy', JSON.stringify(B.filterExempt(['a.com'], [])) === JSON.stringify(['a.com']));

// -------------------------------------------------------------------------- --
console.log('\n' + pass + ' passed, ' + fail + ' failed');
if (fail > 0) process.exitCode = 1;
