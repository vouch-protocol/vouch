// Background message gating and bridge-migration tests. `node browser-extension/test/background.test.js`
const fs = require('fs'), vm = require('vm'), path = require('path'), assert = require('assert');
const EXT = path.join(__dirname, '..') + '/';
const store = {}; const listeners = []; const fetched = []; const accessCalls = []; const badges = [];
const ctx = {
  console: { log() {}, error() {}, warn() {} }, setInterval() {}, setTimeout, clearTimeout, AbortController, URL,
  fetch: async (u, o) => { fetched.push([u, o]); throw new Error('network'); },
  importScripts() {},
  chrome: {
    runtime: { id: 'abc', getURL: (p) => 'chrome-extension://abc/' + p, onMessage: { addListener: (f) => listeners.push(f) }, onInstalled: { addListener() {} }, onStartup: { addListener() {} } },
    storage: { local: {
      get: async (k) => Object.fromEntries([].concat(k).filter((x) => x in store).map((x) => [x, store[x]])),
      set: async (o) => Object.assign(store, o), remove: async (k) => [].concat(k).forEach((x) => delete store[x]),
      setAccessLevel: async (o) => { accessCalls.push(JSON.stringify(o)); } } },
    contextMenus: { onClicked: { addListener() {} }, removeAll() {}, create() {} },
    action: { setBadgeText(o) { badges.push(JSON.stringify(o)); }, setBadgeBackgroundColor() {} },
  },
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(EXT + 'lib/bridge-migration.js', 'utf8'), ctx);
vm.runInContext(fs.readFileSync(EXT + 'background.js', 'utf8').replace(/^importScripts\([\s\S]*?\);/m, ''), ctx);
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
  vm.runInContext(fs.readFileSync(EXT + 'lib/bridge-migration.js', 'utf8'), other);
  vm.runInContext(fs.readFileSync(EXT + 'background.js', 'utf8').replace(/^importScripts\([\s\S]*?\);/m, ''), other);
  assert.ok(heard.length > 0, 'the worker registered its message listener');
}
const page = { tab: { id: 1 }, url: 'https://evil.example/x', id: 'abc' };
const popup = { url: 'chrome-extension://abc/popup.html', id: 'abc' };
const KEY = 'A'.repeat(43);
(async () => {
  for (const a of ['getMyIdentity', 'getAddressBook', 'addContact', 'removeContact', 'migrateKeys', 'signContent', 'getIdentity', 'checkBridgeStatus']) {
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
  // migration never sends a key anywhere
  store.vouch_secret_key = 'deadbeef'; store.vouch_public_key = 'cafe';
  const m = await call({ action: 'migrateKeys' }, popup);
  assert.strictEqual(m.success, false); assert.ok(/turned off/.test(m.error));
  assert.strictEqual(fetched.length, 0, 'no network call during migration');
  assert.strictEqual(store.vouch_secret_key, 'deadbeef');
  // the Bridge token is set only from an extension page, stored, and sent as a bearer header
  assert.strictEqual((await call({ action: 'setBridgeToken', token: 'evil' }, page)).success, false);
  assert.strictEqual(store.vouch_bridge_token, undefined);
  assert.strictEqual((await call({ action: 'getBridgeTokenSet' }, page)).success, false);
  assert.strictEqual((await call({ action: 'setBridgeToken', token: ' tok-123 ' }, popup)).tokenSet, true);
  assert.strictEqual(store.vouch_bridge_token, 'tok-123');
  assert.strictEqual((await call({ action: 'getBridgeTokenSet' }, popup)).tokenSet, true);
  fetched.length = 0;
  await call({ action: 'checkBridgeStatus' }, popup);
  assert.ok(fetched.length > 0, 'bridge calls were made');
  for (const [, o] of fetched) assert.strictEqual(o.headers.Authorization, 'Bearer tok-123');
  // and only the sidecar gets them: a redirect is an error
  for (const [, o] of fetched) assert.strictEqual(o.redirect, 'error');
  // the calls go to the local sidecar's endpoints
  for (const [u] of fetched) assert.ok(u.startsWith('http://127.0.0.1:8877/health'), u);
  // content goes to /sign/content with the content only: the sidecar takes the
  // origin from the browser's Origin header, never from the body
  fetched.length = 0;
  ctx.fetch = async (u, o) => {
    fetched.push([u, o]);
    if (u.endsWith('/health')) return { ok: true, json: async () => ({ ready: true }) };
    return { ok: true, status: 200, json: async () => ({ signature: 'sig', did: 'did:key:z6Mk' }) };
  };
  store.vouch_mode = 'proxy';
  const signed = await call({ action: 'signContent', content: 'hello', origin: 'https://forged.example' }, popup);
  assert.strictEqual(signed.success, true, JSON.stringify(signed));
  const [signUrl, signInit] = fetched.find(([u]) => u.endsWith('/sign/content'));
  assert.strictEqual(signUrl, 'http://127.0.0.1:8877/sign/content');
  assert.deepStrictEqual(JSON.parse(signInit.body), { content: 'hello' });
  assert.strictEqual(signInit.headers.Authorization, 'Bearer tok-123');
  assert.strictEqual(signInit.redirect, 'error');
  // a refusal (the person said no) is an error, not a signature
  ctx.fetch = async (u) => (u.endsWith('/health')
    ? { ok: true, json: async () => ({ ready: true }) }
    : { ok: false, status: 403, text: async () => 'signature request denied by user' });
  const denied = await call({ action: 'signContent', content: 'hello' }, popup);
  assert.strictEqual(denied.success, false);
  assert.ok(/denied/.test(denied.error));
  delete store.vouch_mode;
  assert.strictEqual((await call({ action: 'setBridgeToken', token: '' }, popup)).tokenSet, false);
  assert.strictEqual(store.vouch_bridge_token, undefined);
  console.log('background tests: all passed');
})().catch((e) => { console.error(e); process.exit(1); });
