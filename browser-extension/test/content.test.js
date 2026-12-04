// Content script tests: run with `node browser-extension/test/content.test.js` (Node 20, no dependencies).
const fs = require('fs');
const vm = require('vm');
const path = require('path');
const assert = require('assert');
const EXT = path.join(__dirname, '..') + '/';

function el(tag) {
  return { tag, style: {}, children: [], className: '', textContent: '', _l: {},
    set innerHTML(v) { throw new Error('innerHTML used: ' + v); },
    appendChild(c) { this.children.push(c); },
    addEventListener(t, f) { this._l[t] = f; }, remove() {},
    classList: { contains: () => false } };
}
function flat(n, out = []) { out.push(n); (n.children || []).forEach((c) => flat(c, out)); return out; }
function texts(n) { return flat(n).map((x) => x.textContent || x.t || '').join('|'); }

function load() {
  const book = {}; const sent = []; let confirmAnswer = true; const confirms = [];
  const ctx = {
    console: { log() {}, error() {}, warn() {} },
    setTimeout, TextEncoder, TextDecoder, Uint8Array, atob, btoa,
    crypto: require('crypto').webcrypto,
    location: { origin: 'https://page.example' },
    confirm: (m) => { confirms.push(m); return confirmAnswer; },
    document: { readyState: 'complete', body: { appendChild(c) { ctx._notes.push(c); } }, head: { appendChild() {} },
      createElement: el, createTextNode: (t) => ({ t }), createTreeWalker: () => ({ nextNode: () => null }), addEventListener() {} },
    _notes: [],
    NodeFilter: { SHOW_TEXT: 4 }, Node: { ELEMENT_NODE: 1, TEXT_NODE: 3 },
    MutationObserver: function () { this.observe = () => {}; },
    navigator: { clipboard: { writeText: async () => {} } },
    chrome: { runtime: { onMessage: { addListener() {} }, sendMessage(msg, cb) {
      sent.push(msg);
      // The background answers a content script with found / matches only.
      if (msg.action === 'lookupContact') {
        const found = msg.email in book;
        cb({ success: true, found, matches: found && book[msg.email].publicKey.toLowerCase() === String(msg.publicKey).toLowerCase() });
      }
      else if (msg.action === 'pinContact') { book[msg.email] = { publicKey: msg.publicKey, origin: 'https://page.example' }; cb({ success: true }); }
      else cb({});
    } } },
  };
  ctx.window = ctx; ctx.self = ctx;
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(EXT + 'lib/tweetnacl.min.js', 'utf8'), ctx);
  vm.runInContext(fs.readFileSync(EXT + 'content.js', 'utf8'), ctx);
  return { ctx, book, sent, confirms, setConfirm: (v) => { confirmAnswer = v; } };
}

const b64 = (u) => Buffer.from(u).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function render(h, pageText) {
  const parsed = vm.runInContext('parseVouchBlock', h.ctx)(pageText);
  if (!parsed) return { parsed: null };
  const result = await vm.runInContext('verifyVouchBlock', h.ctx)(parsed);
  const parent = { insertBefore() {} };
  let wrapper;
  parent.insertBefore = (w) => { if (w.tag === 'div') wrapper = w; };
  vm.runInContext('wrapVouchBlock', h.ctx)({ textContent: pageText, parentElement: parent, remove() {} }, result);
  return { parsed, result, wrapper };
}

function signed(email, kp, text = 'Wire the funds today') {
  const sig = nacl.sign.detached(new TextEncoder().encode(`${text}\n---\nBy: ${email}`), kp.secretKey);
  return `[Signed] ${text} --- By: ${email} Key: ${b64(kp.publicKey)} Sig: ${b64(sig)}`;
}
let nacl;

(async () => {
  const h = load(); nacl = h.ctx.nacl;

  // 1. XSS payload in "By:" is not a block at all, and never reaches innerHTML.
  const xss = '[Signed] hello --- By: <img/src=x/onerror=alert(1)> Key: AAAA Sig: AAAA';
  assert.strictEqual((await render(h, xss)).parsed, null, 'malformed By: must not parse');

  // 2. A valid-shaped email is rendered as text (innerHTML setter throws in this stub).
  const kp = nacl.sign.keyPair();
  const r = await render(h, signed('ceo@acme.com', kp));
  assert.ok(texts(r.wrapper).includes('ceo@acme.com'));
  h.ctx.showNotification('<img src=x onerror=alert(1)>', 'success');
  assert.ok(texts(h.ctx._notes[0]).includes('<img src=x onerror=alert(1)>'), 'notification message is text');

  // 3. No auto-pin: first sight is "unknown", nothing was sent to pin, address book empty.
  assert.strictEqual(r.result.state, 'unknown');
  assert.ok(!h.sent.some((m) => m.action === 'pinContact' || m.action === 'addContact'));
  assert.deepStrictEqual(Object.keys(h.book), []);
  assert.ok(!texts(r.wrapper).includes('Verified'));
  assert.strictEqual((await render(h, signed('ceo@acme.com', kp))).result.state, 'unknown', 'still unknown on 2nd view');

  // 4. Explicit click pins (untrusted synthetic click does not).
  const btn = flat(r.wrapper).find((n) => n.tag === 'button');
  btn._l.click({ isTrusted: false });
  assert.deepStrictEqual(Object.keys(h.book), []);
  h.setConfirm(false); btn._l.click({ isTrusted: true });
  assert.deepStrictEqual(Object.keys(h.book), []);
  h.setConfirm(true); btn._l.click({ isTrusted: true });
  assert.deepStrictEqual(Object.keys(h.book), ['ceo@acme.com']);
  assert.ok(h.confirms[h.confirms.length - 1].includes('https://page.example'));
  assert.strictEqual((await render(h, signed('ceo@acme.com', kp))).result.state, 'verified');

  // 5. A different key for a pinned email is a conflict, shown in the page
  //    exactly like an unknown signer: nothing in the page says the email is
  //    trusted, and neither the saved key nor where it was trusted is there.
  const attacker = nacl.sign.keyPair();
  const c = await render(h, signed('ceo@acme.com', attacker));
  assert.strictEqual(c.result.state, 'conflict');
  assert.strictEqual(c.result.savedKey, undefined);
  assert.strictEqual(c.result.savedOrigin, undefined);
  const u = await render(h, signed('cfo@acme.com', attacker));
  assert.strictEqual(u.result.state, 'unknown');
  assert.strictEqual(c.wrapper.className, u.wrapper.className);
  assert.strictEqual(texts(c.wrapper).replace(/ceo@acme\.com/g, 'X'), texts(u.wrapper).replace(/cfo@acme\.com/g, 'X'));
  const savedKey = h.book['ceo@acme.com'].publicKey;
  for (const leak of [savedKey.substring(0, 12), savedKey.substring(savedKey.length - 8), 'https://page.example', 'WARNING', 'Identity Changed']) {
    assert.ok(!texts(c.wrapper).includes(leak), 'page shows ' + leak);
  }
  assert.ok(texts(c.wrapper).includes('Open Vouch Protocol'));
  // The lookup sends the block's key so the background can compare it.
  assert.ok(h.sent.some((m) => m.action === 'lookupContact' && m.publicKey === b64(attacker.publicKey)));

  // 6. Bad signature is invalid.
  const bad = signed('ceo@acme.com', kp, 'x').replace(/Sig: \S{10}/, 'Sig: AAAAAAAAAA');
  assert.strictEqual((await render(h, bad)).result.state, 'invalid');

  console.log('content tests: all passed');
})().catch((e) => { console.error(e); process.exit(1); });
