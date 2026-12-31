// Content script tests: run with `node browser-extension/test/content.test.js` (Node 20, no dependencies).
const fs = require('fs');
const vm = require('vm');
const path = require('path');
const assert = require('assert');
const EXT = path.join(__dirname, '..') + '/';

// Just enough of the DOM: elements, text nodes, and moving them around.
class Node_ {
  constructor(tag, data) {
    this.nodeType = tag ? 1 : 3; this.tagName = tag && tag.toUpperCase(); this.data = data;
    this.childNodes = []; this.parentNode = null; this.style = {}; this.className = ''; this._l = {};
    this.isContentEditable = false;
    this.classList = { contains: (c) => this.className.split(' ').includes(c) };
  }
  get textContent() { return this.nodeType === 3 ? this.data : this.childNodes.map((c) => c.textContent).join(''); }
  set textContent(v) { this.childNodes = []; this.appendChild(new Node_(null, String(v))); }
  set innerHTML(v) { throw new Error('innerHTML used: ' + v); }
  get nextSibling() { const k = this.parentNode.childNodes; return k[k.indexOf(this) + 1] || null; }
  appendChild(c) { return this.insertBefore(c, null); }
  insertBefore(c, ref) {
    if (c.parentNode) c.remove();
    c.parentNode = this;
    this.childNodes.splice(ref ? this.childNodes.indexOf(ref) : this.childNodes.length, 0, c);
    return c;
  }
  remove() { const k = this.parentNode.childNodes; k.splice(k.indexOf(this), 1); this.parentNode = null; }
  splitText(at) {
    const tail = new Node_(null, this.data.slice(at));
    this.data = this.data.slice(0, at);
    this.parentNode.insertBefore(tail, this.nextSibling);
    return tail;
  }
  addEventListener(t, f) { this._l[t] = f; }
}
function el(tag, ...kids) {
  const node = new Node_(tag);
  for (const kid of kids) node.appendChild(typeof kid === 'string' ? new Node_(null, kid) : kid);
  return node;
}
function flat(n, out = []) { out.push(n); n.childNodes.forEach((c) => flat(c, out)); return out; }
function texts(n) { return flat(n).filter((x) => x.nodeType === 3).map((x) => x.data).join('|'); }

function load(records = {}) {
  const body = el('body'); const book = {}; const sent = []; let confirmAnswer = true; const confirms = [];
  const ctx = {
    console: { log() {}, error() {}, warn() {} },
    setTimeout, TextEncoder, TextDecoder, Uint8Array, atob, btoa,
    crypto: require('crypto').webcrypto,
    location: { origin: 'https://page.example' },
    confirm: (m) => { confirms.push(m); return confirmAnswer; },
    document: { readyState: 'complete', body, head: { appendChild() {} },
      createElement: (tag) => el(tag), createTextNode: (t) => new Node_(null, t), addEventListener() {} },
    Node: { ELEMENT_NODE: 1, TEXT_NODE: 3 },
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
      else if (msg.action === 'fetchSignature') cb(records[msg.id] || { success: false, error: 'not found' });
      else cb({});
    } } },
  };
  ctx.window = ctx; ctx.self = ctx;
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(EXT + 'lib/tweetnacl.min.js', 'utf8'), ctx);
  vm.runInContext(fs.readFileSync(EXT + 'content.js', 'utf8'), ctx);
  return { ctx, body, book, sent, confirms, setConfirm: (v) => { confirmAnswer = v; } };
}

const b64 = (u) => Buffer.from(u).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function render(h, pageText) {
  const parsed = vm.runInContext('parseVouchBlock', h.ctx)(pageText);
  if (!parsed) return { parsed: null };
  const result = await vm.runInContext('verifyVouchBlock', h.ctx)(parsed);
  return { parsed, result, wrapper: vm.runInContext('buildBadge', h.ctx)(result) };
}

// The background worker, signing with a saved key. The service is faked: it
// keeps what is posted and gives it back by ID, as the worker does.
function signer(records, email = 'me@example.com', name) {
  const kp = nacl.sign.keyPair(); const hex = (b) => Buffer.from(b).toString('hex');
  const store = { vouch_secret_key: hex(kp.secretKey), vouch_public_key: hex(kp.publicKey), vouch_display_name: name };
  const clicked = []; let copied; let up = true; let next = 0;
  const noop = { addListener() {} };
  const ctx = vm.createContext({
    console: { log() {}, error() {}, warn() {} }, setTimeout, clearTimeout, AbortController, URL, nacl,
    TextEncoder, Uint8Array, btoa, atob, importScripts() {},
    SecureKeys: { initialize: async () => { throw new Error('no IndexedDB'); } },
    fetch: async (url, o) => {
      if (!up) throw new Error('down');
      const id = `id${email.split('@')[0]}${String(next++).padStart(4, '0')}`;
      records[id] = { success: true, ...JSON.parse(o.body) };
      return { ok: true, json: async () => ({ success: true, id, shortlink: `https://vch.sh/${id}` }) };
    },
    chrome: {
      runtime: { id: 'abc', getURL: () => '', onMessage: noop, onInstalled: noop, onStartup: noop },
      storage: { local: { get: async (k) => Object.fromEntries([].concat(k).map((x) => [x, store[x]])) },
        session: { get: async () => ({}), set: async () => {} } },
      contextMenus: { onClicked: { addListener: (f) => clicked.push(f) } },
      identity: { getProfileUserInfo: (o, cb) => cb({ email }) },
      tabs: { sendMessage: async (id, m) => { if (m.action === 'copyToClipboard') copied = m.text; } },
    },
  });
  for (const file of ['lib/signer.js', 'background.js']) {
    vm.runInContext(fs.readFileSync(EXT + file, 'utf8').replace(/^importScripts\([\s\S]*?\);/m, ''), ctx);
  }
  return {
    kp,
    async copy(selectionText, { serviceUp = true } = {}) {
      up = serviceUp; copied = undefined;
      clicked[0]({ menuItemId: 'vouch-sign-selection', selectionText }, { id: 1 });
      for (let i = 0; i < 100 && copied === undefined; i++) await new Promise((r) => setTimeout(r, 2));
      assert.ok(copied, 'a block was copied');
      return copied;
    },
  };
}

// The ways a pasted block ends up in a page.
const linked = (line) => line.split(/(https:\/\/\S+)/).map((part, i) => (i % 2 ? el('a', part) : part));
const LAYOUTS = {
  'one text node': (block) => [el('pre', block)],
  'line breaks': (block) => [el('div', ...block.split('\n').flatMap((l, i) => [...(i ? [el('br')] : []), ...linked(l)]))],
  paragraphs: (block) => block.split('\n').map((l) => el('p', ...linked(l))),
  'spans and a no-break space': (block) => [el('div', ...block.split('\n').map((l) => el('div', el('span', l.replace('Signed by', 'Signed\u00a0by')))))],
  'one line': (block) => [el('p', block.replace(/\n/g, ' '))],
};

async function scan(h, ...nodes) {
  h.body.childNodes = [];
  nodes.forEach((n) => h.body.appendChild(n));
  await vm.runInContext('scanPage', h.ctx)();
  return flat(h.body).filter((n) => n.nodeType === 1 && n.classList.contains('vouch-processed'));
}
const state = (badge) => badge.className.match(/vouch-block-(\w+)/)[1];
const lookups = (h) => h.sent.filter((m) => m.action === 'fetchSignature').map((m) => m.id);

async function copiedBlocks() {
  const records = {};
  const me = signer(records);
  const short = await me.copy('Wire the funds today ');   // a double click often takes the space
  const full = await me.copy('First line\nSecond line <img src=x onerror=alert(1)>', { serviceUp: false });
  const id = short.split('/').pop();
  const rec = records[id];
  assert.strictEqual(rec.text, 'Wire the funds today', 'outer spaces are not signed');
  assert.strictEqual(short, `✅ Signed by me@example.com\n🔗 https://vch.sh/${id}`);
  assert.ok(full.startsWith('[Signed]\nFirst line\n'));
  const hexOf = (v) => Buffer.from(v, 'base64url').toString('hex');
  const link = (url) => `[Signed]\n${rec.text}\n---\nBy: ${rec.email}\n🔗 ${url}`;
  const hex = `[Signed]\n${rec.text}\n---\nSigned-by: ${rec.email}\nKey: ${hexOf(rec.key)}\nSig: ${hexOf(rec.sig)}`;
  const forms = {
    short, full, hex,
    'old badge, v/ link': short.replace('https://vch.sh/', 'https://vouch-protocol.com/v/'),
    'old badge, v. link': short.replace('https://vch.sh/', 'https://v.vouch-protocol.com/'),
    'signed text with a link': link(`https://vouch-protocol.com/v/${id}`),
    'signed text with a short link': link(`https://vch.sh/${id}`),
  };

  // every form, however it was pasted, gets one badge with the signed text
  for (const [form, block] of Object.entries(forms)) {
    for (const [layout, make] of Object.entries(LAYOUTS)) {
      // a signed line break cannot come back from a one-line paste
      if (form === 'full' && layout === 'one line') continue;
      const h = load(records);
      const badges = await scan(h, el('p', 'before'), ...make(block), el('p', 'after'));
      const what = `${form}, ${layout}`;
      assert.strictEqual(badges.length, 1, what);
      assert.strictEqual(state(badges[0]), 'unknown', what);
      assert.ok(texts(badges[0]).includes(form === 'full' ? 'Second line <img src=x onerror=alert(1)>' : rec.text), what);
      assert.ok(!flat(h.body).some((n) => n.tagName === 'IMG' && n.src === 'x'), 'markup stays text');
      assert.ok(texts(h.body).startsWith('before') && texts(h.body).endsWith('after'), what);
      assert.deepStrictEqual(lookups(h), ['full', 'hex'].includes(form) ? [] : [id], what);
      assert.deepStrictEqual(Object.keys(h.book), [], 'nobody is trusted without a click');
      // a second scan adds nothing
      await vm.runInContext('scanPage', h.ctx)();
      assert.strictEqual(flat(h.body).filter((n) => n.nodeType === 1 && n.classList.contains('vouch-processed')).length, 1, what);
    }
  }

  // changed text shows Invalid, and the page keeps its own words
  for (const form of ['full', 'hex', 'signed text with a link']) {
    const changed = forms[form].replace('First', 'Worst').replace('funds', 'files');
    for (const make of [LAYOUTS['one text node'], LAYOUTS.paragraphs]) {
      const h = load(records);
      const badges = await scan(h, ...make(changed));
      assert.deepStrictEqual(badges.map(state), ['invalid'], form);
      assert.ok(texts(h.body).includes(form === 'full' ? 'Worst' : 'files'), form);
    }
  }

  // a block that names one person and links another's ID shows the real signer
  const bob = signer(records, 'bob@example.com');
  const bobs = await bob.copy('Bob wrote this');
  const h = load(records);
  h.book['me@example.com'] = { publicKey: rec.key };
  let badges = await scan(h, el('pre', `✅ Signed by me@example.com\n🔗 ${bobs.split('\n🔗 ')[1]}`));
  assert.deepStrictEqual(badges.map(state), ['unknown']);
  assert.ok(texts(badges[0]).includes('bob@example.com') && !texts(badges[0]).includes('me@example.com'));
  badges = await scan(load(records), el('pre', link(bobs.split('\n🔗 ')[1])));
  assert.deepStrictEqual(badges.map(state), ['invalid']);
  // trusted only when the record's key is the pinned one
  h.body.childNodes = [];
  assert.deepStrictEqual((await scan(h, el('pre', short))).map(state), ['verified']);

  // an ID nobody has, or a service that is down: Could not check, and the link stays on the page
  const gone = load(records);
  assert.deepStrictEqual((await scan(gone, el('pre', '✅ Signed by me\n🔗 https://vch.sh/nothing123'))).map(state), ['unread']);
  assert.ok(texts(gone.body).includes('Could not check'));
  assert.ok(texts(gone.body).includes('https://vch.sh/nothing123'));

  // other sites and other shapes of ID are never looked up
  for (const url of [`https://evil.example/v/${id}`, `https://evilvch.sh/${id}`, `https://vch.sh.evil.example/${id}`,
    `https://evil.example/vch.sh/${id}`, 'https://vch.sh/abc', `https://vch.sh/${'a'.repeat(33)}`, 'https://vch.sh/ab_cd-ef']) {
    const x = load(records);
    assert.strictEqual((await scan(x, el('pre', `✅ Signed by me\n🔗 ${url}`), el('pre', link(url)))).length, 0, url);
    assert.deepStrictEqual(lookups(x), [], url);
  }

  // a post still being written is left alone
  const editor = el('div', short); editor.isContentEditable = true;
  const typing = load(records);
  assert.strictEqual((await scan(typing, editor, el('textarea', full))).length, 0);
  assert.deepStrictEqual(lookups(typing), []);

  // a mention of [Signed] does not swallow the block after it
  assert.deepStrictEqual((await scan(load(records), el('p', 'Look for [Signed] blocks.'), el('pre', full))).map(state), ['unknown']);

  // 500 blocks, in one text node and in many elements: each gets its badge
  for (const nodes of [[el('pre', Array(500).fill(`${short}\n\n${full}`).slice(0, 250).join('\n\n'))],
    Array.from({ length: 500 }, (_, i) => el('div', ...LAYOUTS['line breaks'](i % 2 ? short : full)))]) {
    const many = load(records);
    const found = await scan(many, ...nodes);
    assert.strictEqual(found.length, 500);
    assert.ok(found.every((b) => state(b) === 'unknown'));
    assert.strictEqual(lookups(many).length, 1, 'one lookup per ID');
  }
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
  assert.ok(texts(h.body.childNodes[0]).includes('<img src=x onerror=alert(1)>'), 'notification message is text');

  // 3. No auto-pin: first sight is "unknown", nothing was sent to pin, address book empty.
  assert.strictEqual(r.result.state, 'unknown');
  assert.ok(!h.sent.some((m) => m.action === 'pinContact' || m.action === 'addContact'));
  assert.deepStrictEqual(Object.keys(h.book), []);
  assert.ok(!texts(r.wrapper).includes('Verified'));
  assert.strictEqual((await render(h, signed('ceo@acme.com', kp))).result.state, 'unknown', 'still unknown on 2nd view');

  // 4. Explicit click pins (untrusted synthetic click does not).
  const btn = flat(r.wrapper).find((n) => n.tagName === 'BUTTON');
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

  await copiedBlocks();

  console.log('content tests: all passed');
})().catch((e) => { console.error(e); process.exit(1); });
