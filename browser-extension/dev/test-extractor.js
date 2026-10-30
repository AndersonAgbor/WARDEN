require(require('path').join(__dirname, '..', 'common.js'));
const W = globalThis.WARDEN;

const cases = [
  // [input, expected array]
  ['see https://Example.COM/a?token=SECRET123&utm_source=x now', ['https://Example.COM/a?token=SECRET123&utm_source=x']],
  ['setup.py', []],
  ['main.rs', []],
  ['config.toml', []],
  ['main.rs/ok', ['main.rs/ok']],
  ['run setup.py --help', []],
  ['go to example.com/path', ['example.com/path']],
  ['go to example.com', ['example.com']],  // known TLD is enough on its own (mirrors Rust plausible_bare)
  ['www.example.com', ['www.example.com']],
  ['check http://a.io', ['http://a.io']],
  ['(see https://example.com/a(b))', ['https://example.com/a(b)']],
  ['https://example.com/a(b)', ['https://example.com/a(b)']],  // balanced group inside the URL survives
  ['[https://example.com/x(y)]', ['https://example.com/x(y)']],
  ['(see https://example.com/a).', ['https://example.com/a']],
  ['https://example.com/a)', ['https://example.com/a']],
  ['https://example.com/a.', ['https://example.com/a']],
  ['<https://example.com/x>', ['https://example.com/x']],
  ['mail me at bob@example.com', []],  // at-sign binding rejected
  ['ftp://example.com/file', []],
  ['javascript:alert(1)', []],
  ['file:///etc/passwd', []],
  ['data:text/html,<b>hi</b>', []],
  ['https://example.com/a https://example.com/a/', ['https://example.com/a']],
  ['https://EXAMPLE.com/x', ['https://EXAMPLE.com/x']],
  ['https://example.com/x', ['https://example.com/x']],
  ['slack: https://app.slack.com/archives/C1/p2 and https://github.com/a/b', ['https://app.slack.com/archives/C1/p2','https://github.com/a/b']],
  ['lo.ng', ['lo.ng']],  // 'ng' is a known TLD, mirrors Rust reputable-TLD rule
  ['x.co', ['x.co']],
  ['eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef', []],
  ['https://example.com/a?x=1#frag', ['https://example.com/a?x=1#frag']],
  ['Visit https://example.com/a%20b!', ['https://example.com/a%20b']],
  ['localhost:8080/x', []],
  ['127.0.0.1:8080/x', []],
  ['http://127.0.0.1:8080/x', ['http://127.0.0.1:8080/x']],
  ['https://example.com/a?q=(x)', ['https://example.com/a?q=(x)']],
  ['https://example.com/path/with(parens)(and more)', ['https://example.com/path/with(parens)']],
  ['https://example.com/x(a))', ['https://example.com/x(a)']],  // one ')' closes the group, the last is prose
  ['see: example.com/x', ['example.com/x']],
  ['ftp://example.com/f', []],
  ['file:///etc/passwd', []],
  ['ws://example.com/socket', []],
  ['javascript:alert(1)', []],
  ['some text www.foo.co.uk/a/b?c=d, and more', ['www.foo.co.uk/a/b?c=d']],
  ['a.b.c.dev/x', ['a.b.c.dev/x']],
  ['README.md', []],
  ['npm i left-pad@1.2.3', []],
  ['url=,https://example.com/a', ['https://example.com/a']],
];

let pass = 0, fail = 0;
for (const [input, expected] of cases) {
  const got = W.extractUrls(input);
  const ok = JSON.stringify(got) === JSON.stringify(expected);
  if (ok) pass++; else { fail++; console.log('MISMATCH', JSON.stringify(input), '\n   got     ', JSON.stringify(got), '\n   expected', JSON.stringify(expected)); }
}

// 8192 cap + dedupe + ordering
const longUrl = 'https://example.com/' + 'a'.repeat(9000);
const gotLong = W.extractUrls(longUrl);
console.log('long-url cap   :', gotLong.length === 0 ? 'PASS (over-8192 rejected)' : 'FAIL ' + gotLong[0].length);

// budget/deadline must not throw
const big = ('https://example.com/' + Math.random().toString(36).slice(2) + ' ').repeat(20000);
const t0 = Date.now();
const many = W.extractUrls(big, { max: 8, deadline: Date.now() + 1 });
console.log('big-input cap  :', many.length <= 8 ? 'PASS (' + many.length + ' urls, ' + (Date.now() - t0) + ' ms)' : 'FAIL');

// 256 KiB body abort
console.log('shouldScanBody  small form  :', W.shouldScanBody({ requestBody: { formData: { a: ['x'] } } }) === true ? 'PASS' : 'FAIL');
console.log('shouldScanBody  300KiB raw  :', W.shouldScanBody({ requestBody: { raw: [{ bytes: new ArrayBuffer(300 * 1024) }] } }) === false ? 'PASS' : 'FAIL');
console.log('shouldScanBody  10KiB raw   :', W.shouldScanBody({ requestBody: { raw: [{ bytes: new ArrayBuffer(10 * 1024) }] } }) === true ? 'PASS' : 'FAIL');

// decoding
const enc = new TextEncoder().encode('{"note":"https://hidden.example/x"}');
const decoded = W.bodyTextFromRequestDetails({ requestBody: { raw: [{ bytes: enc.buffer }] } });
console.log('raw decode      :', decoded.includes('https://hidden.example/x') ? 'PASS' : 'FAIL: ' + JSON.stringify(decoded));
console.log('formData decode :', W.bodyTextFromRequestDetails({ requestBody: { formData: { message: ['see https://f.example/y'] } } }).includes('https://f.example/y') ? 'PASS' : 'FAIL');
console.log('binary skip     :', W.textFromRawPart({ bytes: new Uint8Array([0,1,2,3]).buffer }, 1024) === '' ? 'PASS' : 'FAIL');

// wire shape: exactly the frozen keys
const msg = W.buildNativeMessage('navigation', 'https://example.com/x', 'https://a.com', 'title');
const keys = Object.keys(msg).sort().join(',');
console.log('wire keys       :', keys === 'browser,kind,page_origin,tab_title,ts,url,v' ? 'PASS (' + keys + ')' : 'FAIL (' + keys + ')');
console.log('wire rejects js :', W.buildNativeMessage('navigation', 'javascript:alert(1)') === null ? 'PASS' : 'FAIL');
console.log('wire rejects ftp:', W.buildNativeMessage('navigation', 'ftp://example.com/f') === null ? 'PASS' : 'FAIL');
console.log('wire rejects <8k:', W.buildNativeMessage('navigation', 'https://example.com/' + 'a'.repeat(9000)) === null ? 'PASS' : 'FAIL');
console.log('wire bad kind   :', W.buildNativeMessage('websocket', 'https://example.com/x') === null ? 'PASS' : 'FAIL');
console.log('origin          :', W.originOf('https://app.slack.com/archives/C1?x=1') === 'https://app.slack.com' ? 'PASS' : 'FAIL');
console.log('excluded sub    :', W.isExcluded('https://mail.example.com/x', ['example.com']) ? 'PASS' : 'FAIL');
console.log('excluded no     :', W.isExcluded('https://notexample.com/x', ['example.com']) === false ? 'PASS' : 'FAIL');

console.log('\nsimple cases    :', pass + ' passed, ' + fail + ' failed');
if (fail > 0) process.exitCode = 1;
