// Background worker tests: message gating, warnings, the update clean-up and signing. `node browser-extension/test/background.test.js`
const fs = require('fs'), vm = require('vm'), path = require('path'), assert = require('assert');
const EXT = path.join(__dirname, '..') + '/';
const store = {}; const listeners = []; const fetched = []; const accessCalls = []; const badges = [];
const session = {}; const installed = []; const started = []; const menuClicked = []; const tabLoaded = []; const timers = [];
const nacl = require(EXT + 'lib/tweetnacl.min.js');
const ctx = {
  console: { log() {}, error() {}, warn() {} }, setTimeout, clearTimeout, AbortController, URL,
  setInterval: (f) => timers.push(f), nacl, TextEncoder, Uint8Array, btoa, atob, crypto: require('crypto').webcrypto,
  // no IndexedDB here, so the worker signs with the key saved in extension storage
  SecureKeys: { initialize: async () => { throw new Error('no IndexedDB'); } },
  fetch: async (u, o) => { fetched.push([u, o]); throw new Error('network'); },
  importScripts() {},
  chrome: {
    runtime: { id: 'abc', getURL: (p) => 'chrome-extension://abc/' + p, onMessage: { addListener: (f) => listeners.push(f) }, onInstalled: { addListener: (f) => installed.push(f) }, onStartup: { addListener: (f) => started.push(f) } },
    identity: { getProfileUserInfo: (o, cb) => cb({ email: 'me@example.com' }) },
    tabs: { sendMessage: async () => {}, onUpdated: { addListener: (f) => tabLoaded.push(f) }, onRemoved: { addListener() {} } },
    storage: { local: {
      get: async (k) => Object.fromEntries([].concat(k).filter((x) => x in store).map((x) => [x, store[x]])),
      set: async (o) => Object.assign(store, o), remove: async (k) => [].concat(k).forEach((x) => delete store[x]),
      setAccessLevel: async (o) => { accessCalls.push(JSON.stringify(o)); } },
      session: { get: async () => JSON.parse(JSON.stringify(session)), set: async (o) => Object.assign(session, JSON.parse(JSON.stringify(o))) } },
    contextMenus: { onClicked: { addListener: (f) => menuClicked.push(f) }, removeAll() {}, create() {} },
    action: { setBadgeText(o) { badges.push(JSON.stringify(o)); }, setBadgeBackgroundColor() {} },
  },
};
vm.createContext(ctx);
const background = fs.readFileSync(EXT + 'background.js', 'utf8').replace(/^importScripts\([\s\S]*?\);/m, '');
vm.runInContext(fs.readFileSync(EXT + 'lib/signer.js', 'utf8'), ctx);
vm.runInContext(background, ctx);
const call = (msg, sender) => new Promise((res) => {
  let answered = false; const reply = (r) => { if (!answered) { answered = true; res(r); } };
  listeners.forEach((l) => l(msg, sender, reply));
  setTimeout(() => reply('NO-RESPONSE'), 50);
});
// storage is closed to content scripts as soon as the worker starts
assert.deepStrictEqual(accessCalls, [JSON.stringify({ accessLevel: 'TRUSTED_CONTEXTS' })]);
// a browser without setAccessLevel, or one that refuses it, still loads the worker
for (const setAccessLevel of [undefined, async () => { throw new Error('unsupported'); }, () => { throw new Error('sync'); }]) {
  const heard = [];
  const other = vm.createContext({
    ...ctx,
    chrome: { ...ctx.chrome,
      runtime: { ...ctx.chrome.runtime, onMessage: { addListener: (f) => heard.push(f) } },
      storage: { local: { ...ctx.chrome.storage.local, setAccessLevel } } },
  });
  vm.runInContext(background, other);
  assert.ok(heard.length > 0, 'the worker registered its message listener');
}
const page = { tab: { id: 1 }, url: 'https://evil.example/x', id: 'abc' };
const popup = { url: 'chrome-extension://abc/popup.html', id: 'abc' };
const KEY = 'A'.repeat(43);
(async () => {
  for (const a of ['getMyIdentity', 'getAddressBook', 'addContact', 'removeContact']) {
    const r = await call({ action: a, email: 'a@b.co', publicKey: KEY }, page);
    assert.strictEqual(r.success, false, a + ' must be refused from a page');
  }
  // content script may pin, only with valid shapes, origin recorded from the sender
  assert.strictEqual((await call({ action: 'pinContact', email: '<b>@x', publicKey: KEY }, page)).success, false);
  assert.strictEqual((await call({ action: 'pinContact', email: 'a@b.co', publicKey: KEY, origin: 'https://forged' }, page)).success, true);
  assert.strictEqual(store.vouch_address_book['a@b.co'].origin, 'https://evil.example');
  // a different key cannot replace a pinned one from a page
  assert.strictEqual((await call({ action: 'pinContact', email: 'a@b.co', publicKey: 'B'.repeat(43) }, page)).success, false);
  assert.strictEqual(store.vouch_address_book['a@b.co'].publicKey, KEY);
  // a content script learns only whether a key matches, never the saved key or origin
  const hit = await call({ action: 'lookupContact', email: 'a@b.co', publicKey: KEY }, page);
  assert.deepStrictEqual([hit.found, hit.matches, hit.contact], [true, true, undefined]);
  const other = 'C'.repeat(43);
  const miss = await call({ action: 'lookupContact', email: 'a@b.co', publicKey: other }, page);
  assert.deepStrictEqual([miss.found, miss.matches, miss.contact], [true, false, undefined]);
  assert.ok(!JSON.stringify(miss).includes(KEY) && !JSON.stringify(miss).includes('evil.example'));
  const none = await call({ action: 'lookupContact', email: 'z@b.co', publicKey: other }, page);
  assert.deepStrictEqual([none.found, none.matches], [false, false]);
  // the mismatch is listed for the popup only, with the badge set on that tab
  assert.strictEqual((await call({ action: 'getPageConflicts', tabId: 1 }, page)).success, false);
  const listed = await call({ action: 'getPageConflicts', tabId: 1 }, popup);
  assert.strictEqual(listed.data.length, 1);
  assert.strictEqual(listed.data[0].email, 'a@b.co');
  assert.strictEqual(listed.data[0].savedKey, KEY);
  assert.strictEqual(listed.data[0].blockKey, other);
  assert.deepStrictEqual(badges, [JSON.stringify({ tabId: 1, text: '!' })]);
  // an extension page still gets the whole contact
  assert.strictEqual((await call({ action: 'lookupContact', email: 'a@b.co' }, popup)).contact.publicKey, KEY);
  // no message action reaches a local signing program any more
  for (const a of ['migrateKeys', 'signContent', 'getIdentity', 'checkBridgeStatus', 'setBridgeToken', 'getBridgeTokenSet']) {
    assert.strictEqual(await call({ action: a, token: 't', content: 'x' }, popup), 'NO-RESPONSE', a);
  }
  // warnings outlive the worker: a new worker reads them from session storage
  const again = [];
  vm.runInContext(background, vm.createContext({ ...ctx,
    chrome: { ...ctx.chrome, runtime: { ...ctx.chrome.runtime, onMessage: { addListener: (f) => again.push(f) } } } }));
  const after = await new Promise((res) => again[0]({ action: 'getPageConflicts', tabId: 1 }, popup, res));
  assert.deepStrictEqual([after.data.length, after.data[0].blockKey], [1, other]);
  // and a new page in the tab clears them
  tabLoaded.forEach((l) => l(1, { status: 'loading' }));
  await new Promise((r) => setTimeout(r, 10));
  assert.strictEqual((await call({ action: 'getPageConflicts', tabId: 1 }, popup)).data.length, 0);
  assert.deepStrictEqual(session.vouch_page_conflicts, []);

  // an update deletes the old token and mode, and nothing else
  Object.assign(store, {
    vouch_bridge_token: 'tok-123', vouch_mode: 'proxy', vouch_bridge_did: 'did:key:z6Mk',
    vouch_migrated_at: '2026-01-01T00:00:00Z', vouch_display_name: 'Asha',
  });
  const keypair = nacl.sign.keyPair();
  const hex = (b) => Buffer.from(b).toString('hex');
  store.vouch_secret_key = hex(keypair.secretKey);
  store.vouch_public_key = hex(keypair.publicKey);
  const kept = { ...store };
  for (const k of ['vouch_bridge_token', 'vouch_mode', 'vouch_bridge_did', 'vouch_migrated_at']) delete kept[k];
  for (const l of installed) await l({ reason: 'update' });
  assert.deepStrictEqual(store, kept);

  // a person whose stored state still says sidecar mode signs with their own key
  Object.assign(store, { vouch_mode: 'proxy', vouch_bridge_token: 'tok-123' });
  for (const l of menuClicked) l({ menuItemId: 'vouch-sign-selection', selectionText: 'hello' }, { id: 1 });
  for (const l of started) l();
  await new Promise((r) => setTimeout(r, 100));
  const [url, init] = fetched.find(([u]) => u.endsWith('/api/sign'));
  assert.strictEqual(url, 'https://api.vouch-protocol.com/api/sign');
  const sent = JSON.parse(init.body);
  assert.ok(nacl.sign.detached.verify(new TextEncoder().encode('hello\n---\nBy: me@example.com'),
    Buffer.from(sent.sig, 'base64url'), keypair.publicKey), 'signed with the saved key');

  // nothing is ever sent to this computer, not on a timer either
  assert.strictEqual(timers.length, 0, 'no polling');
  for (const [u, o] of fetched) {
    assert.ok(!/127\.0\.0\.1|localhost/.test(u), u);
    assert.ok(!JSON.stringify(o || {}).includes('tok-123'), 'the old token is never sent');
  }
  console.log('background tests: all passed');
})().catch((e) => { console.error(e); process.exit(1); });
