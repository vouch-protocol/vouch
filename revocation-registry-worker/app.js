// HTTP routes of the test revocation registry. worker.js loads the canonical
// core and calls handle(); the node tests call it the same way with a stand-in
// for the Durable Object namespace.
//
//   GET  /                                    index for people (HTML)
//   GET  /index.json                          the same for programs
//   GET  /.well-known/did.json                issuer DID document
//   GET  /.well-known/did-revocations.json    DID-level revocation list
//   GET  /status/fixed                        fixed status list (1 and 3 set)
//   GET  /status/live/<Monday>                this week's or last week's live list
//   GET  /agents/<name>/did.json              good, revoked or scheduled
//   GET  /samples/index.json, /samples/<name>.json
//   POST /api/credentials                     mint a 72-hour credential
//   POST /api/credentials/revoke              revoke it with its token
import * as lib from "./lib.js";

class HttpError extends Error {
  constructor(status, message, headers = {}) {
    super(message);
    this.status = status;
    this.headers = headers;
  }
}

const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, HEAD, POST, OPTIONS",
  "access-control-allow-headers": "content-type",
  "access-control-max-age": "86400",
};
const BASE_HEADERS = { "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", ...CORS };
const CACHE_SHORT = "public, max-age=300";
// The DID-level list does not change; a short max-age keeps any change quick to reach readers.
const CACHE_DID_LIST = "public, max-age=60";
// A live list must show a revocation at once.
const NO_STORE = "no-store";
// While a new secret rolls out, the Worker and the Durable Object may hold
// different keys for a moment.
const KEY_CHANGE_RETRY_SECONDS = 5;

function json(body, status = 200, cache = NO_STORE, extra = {}) {
  return new Response(JSON.stringify(body, null, 2) + "\n", {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": cache, ...BASE_HEADERS, ...extra },
  });
}

function html(text) {
  return new Response(text, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": CACHE_SHORT,
      "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      ...BASE_HEADERS,
    },
  });
}

// ---------------------------------------------------------------------------
// Per-isolate memo of the deterministic documents (fixed list, samples)
// ---------------------------------------------------------------------------

const memo = new Map();

function remember(key, make) {
  if (!memo.has(key)) {
    const pending = make();
    pending.catch(() => memo.delete(key));
    memo.set(key, pending);
    if (memo.size > 32) memo.delete(memo.keys().next().value);
  }
  return memo.get(key);
}

function fixedList(core, cfg, keys, nowMs) {
  return remember(`fixed:${keys.issuer.public_b64}:${lib.dayStart(nowMs)}`, () =>
    lib.fixedStatusList(core, cfg, keys, nowMs)
  );
}

function samples(core, cfg, keys, nowMs) {
  return remember(`samples:${keys.issuer.public_b64}:${lib.monthStart(nowMs)}:${lib.dayStart(nowMs)}`, async () =>
    lib.buildSamples(core, cfg, keys, await fixedList(core, cfg, keys, nowMs), nowMs)
  );
}

// ---------------------------------------------------------------------------
// Durable Object, rate limits, request bodies
// ---------------------------------------------------------------------------

async function callRegistry(env, name, payload) {
  const ns = env.REGISTRY;
  if (!ns) throw new lib.ConfigError("the REGISTRY binding is missing");
  const stub = ns.get(ns.idFromName(name));
  const res = await stub.fetch("https://registry.internal/op", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
  const out = await res.json();
  if (out.error === "internal" || out.error === "bad_request") throw new Error(`registry ${out.error}`);
  return out;
}

function retryAfter(ms) {
  return { "retry-after": String(Math.max(1, Math.ceil(ms / 1000))) };
}

function keyChanged() {
  return new HttpError(503, "the registry's key is changing; try again in a moment", {
    "retry-after": String(KEY_CHANGE_RETRY_SECONDS),
  });
}

/**
 * Count one request of `kind` from this client (an IPv4 address or an IPv6
 * /64) this hour, inside the client's own Durable Object, so parallel requests
 * cannot slip past the limit. Refuse past the limit.
 */
async function rateLimit(env, keys, request, kind, nowMs) {
  const name = await lib.rateObjectName(keys, request.headers.get("cf-connecting-ip"));
  const out = await callRegistry(env, name, { op: "rate", kind, nowMs });
  if (out.allowed !== true) {
    throw new HttpError(429, "too many requests from this address; try again later", retryAfter(out.retryAfterMs));
  }
}

async function readJsonBody(request, { allowEmpty = false } = {}) {
  const declared = Number(request.headers.get("content-length") || "0");
  if (declared > lib.MAX_BODY_BYTES) throw new HttpError(413, `the body is larger than ${lib.MAX_BODY_BYTES} bytes`);
  const chunks = [];
  let total = 0;
  if (request.body) {
    const reader = request.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > lib.MAX_BODY_BYTES) {
        await reader.cancel();
        throw new HttpError(413, `the body is larger than ${lib.MAX_BODY_BYTES} bytes`);
      }
      chunks.push(value);
    }
  }
  const bytes = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    bytes.set(c, at);
    at += c.byteLength;
  }
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new HttpError(400, "the body is not UTF-8");
  }
  if (!text.trim()) {
    if (allowEmpty) return {};
    throw new HttpError(400, "a JSON body is required");
  }
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new HttpError(400, "the body is not JSON");
  }
  if (!lib.isObject(value)) throw new HttpError(400, "the body must be a JSON object");
  return value;
}

// ---------------------------------------------------------------------------
// GET
// ---------------------------------------------------------------------------

async function serveList(core, cfg, keys, list, nowMs, cache) {
  // Read every list back with the core before it goes out.
  if (!lib.servable(core, cfg, keys.issuer.public_b64, list, nowMs)) {
    console.error("refusing to serve a status list that does not check out", list && list.id);
    throw new HttpError(503, "the status list is being prepared; try again shortly");
  }
  return json(list, 200, cache);
}

async function get(path, env, core, cfg, keys, nowMs) {
  if (path === "/") return html(lib.indexHtml(lib.indexDocument(cfg, keys, nowMs)));
  if (path === "/index.json") return json(lib.indexDocument(cfg, keys, nowMs), 200, CACHE_SHORT);
  if (path === "/.well-known/did.json") return json(lib.issuerDidDocument(cfg, keys), 200, CACHE_SHORT);

  // The DID-level list names the three pre-issued agents only, so the Worker
  // writes it itself and no request for it reaches a Durable Object.
  if (path === "/.well-known/did-revocations.json") return json(lib.didRevocationsDocument(cfg), 200, CACHE_DID_LIST);

  if (path === "/status/fixed") return serveList(core, cfg, keys, await fixedList(core, cfg, keys, nowMs), nowMs, CACHE_SHORT);

  let m = /^\/status\/live\/([0-9-]{10})$/.exec(path);
  if (m) {
    if (lib.servableMonday(m[1], nowMs) === null) throw new HttpError(404, "no live list is served for that week");
    const out = await callRegistry(env, `live:${m[1]}`, {
      op: "live-list",
      monday: m[1],
      nowMs,
      signer: lib.signerOf(cfg, keys),
    });
    if (out.error === "key_changed") throw keyChanged();
    return serveList(core, cfg, keys, out.list, nowMs, NO_STORE);
  }

  m = /^\/agents\/([a-z0-9-]{1,64})\/did\.json$/.exec(path);
  if (m) {
    if (!lib.PREISSUED_AGENTS.includes(m[1])) throw new HttpError(404, "no such test agent");
    return json(lib.agentDidDocument(cfg, m[1], keys.agents[m[1]].multikey), 200, CACHE_SHORT);
  }

  if (path === "/samples/index.json") return json(lib.samplesIndexDocument(cfg), 200, CACHE_SHORT);
  m = /^\/samples\/([a-z-]{1,40})\.json$/.exec(path);
  if (m) {
    const all = await samples(core, cfg, keys, nowMs);
    if (!Object.prototype.hasOwnProperty.call(all, m[1])) throw new HttpError(404, "no such sample");
    return json(all[m[1]], 200, CACHE_SHORT);
  }

  if (path === "/robots.txt") {
    return new Response("User-agent: *\nAllow: /\n", { headers: { "content-type": "text/plain", ...BASE_HEADERS } });
  }
  throw new HttpError(404, "not found");
}

// ---------------------------------------------------------------------------
// POST
// ---------------------------------------------------------------------------

async function mintCredential(request, env, core, cfg, keys, nowMs) {
  await readJsonBody(request, { allowEmpty: true });
  await rateLimit(env, keys, request, "mint", nowMs);
  const monday = lib.mondayName(nowMs);
  const token = lib.newToken();
  // The week's Durable Object signs the credential and checks it against the
  // live list before it stores anything.
  const out = await callRegistry(env, `live:${monday}`, {
    op: "mint",
    monday,
    nowMs,
    tokenHash: await lib.hashToken(token),
    signer: lib.signerOf(cfg, keys),
  });
  if (out.error === "full") throw new HttpError(503, "this week's test list is full; try again next week");
  if (out.error === "busy") {
    throw new HttpError(503, "the test registry has minted as many credentials as it will this hour; try again later", retryAfter(out.retryAfterMs));
  }
  if (out.error === "key_changed") throw keyChanged();
  if (out.error || !Number.isInteger(out.index)) throw new Error("the registry did not mint");
  const listUrl = cfg.urls.liveList(monday);
  const revokeBody = { statusListCredential: listUrl, statusListIndex: String(out.index), revokeToken: token };
  return json(
    {
      notice: lib.NOTICE,
      credential: out.credential,
      statusListCredential: listUrl,
      statusListIndex: String(out.index),
      revokeToken: token,
      revoke: { method: "POST", url: cfg.urls.revokeCredential, body: revokeBody },
    },
    201
  );
}

async function revokeCredential(request, env, core, cfg, keys, nowMs) {
  const body = await readJsonBody(request);
  await rateLimit(env, keys, request, "revoke", nowMs);
  const { statusListCredential: url, statusListIndex, revokeToken } = body;
  const prefix = cfg.urls.liveList("");
  const monday = typeof url === "string" && url.startsWith(prefix) ? url.slice(prefix.length) : null;
  if (monday === null || lib.servableMonday(monday, nowMs) === null) {
    throw new HttpError(400, "statusListCredential must be this week's or last week's live list on this host");
  }
  const index = lib.parseIndex(statusListIndex);
  if (index === null) throw new HttpError(400, "statusListIndex must be a decimal string, as in the credential");
  if (!lib.isToken(revokeToken)) throw new HttpError(403, "the revoke token does not match this credential");
  const out = await callRegistry(env, `live:${monday}`, {
    op: "revoke-credential",
    monday,
    index,
    tokenHash: await lib.hashToken(revokeToken),
    nowMs,
    signer: lib.signerOf(cfg, keys),
  });
  if (out.error === "key_changed") throw keyChanged();
  if (out.error) throw new HttpError(403, "the revoke token does not match this credential");
  return json({
    notice: lib.NOTICE,
    revoked: true,
    alreadyRevoked: out.alreadyRevoked,
    statusListCredential: url,
    statusListIndex: String(index),
  });
}

const POST_ROUTES = {
  "/api/credentials": mintCredential,
  "/api/credentials/revoke": revokeCredential,
};

// ---------------------------------------------------------------------------
// Entry
// ---------------------------------------------------------------------------

export async function handle(request, env, core, nowMs = Date.now()) {
  const method = request.method;
  if (method === "OPTIONS") return new Response(null, { status: 204, headers: BASE_HEADERS });
  const path = new URL(request.url).pathname;
  try {
    const cfg = lib.configFrom(env);
    const keys = await lib.deriveKeys(core, env.REVOCATION_SEED_B64);
    if (method === "GET" || method === "HEAD") {
      const res = await get(path, env, core, cfg, keys, nowMs);
      return method === "HEAD" ? new Response(null, { status: res.status, headers: res.headers }) : res;
    }
    if (method === "POST" && Object.prototype.hasOwnProperty.call(POST_ROUTES, path)) {
      return await POST_ROUTES[path](request, env, core, cfg, keys, nowMs);
    }
    if (method === "POST") throw new HttpError(404, "not found");
    throw new HttpError(405, "method not allowed", { allow: "GET, HEAD, POST, OPTIONS" });
  } catch (err) {
    if (err instanceof HttpError) return json({ error: err.message }, err.status, NO_STORE, err.headers);
    if (err instanceof lib.ConfigError) return json({ error: "the test registry is not configured yet" }, 503);
    console.error("request failed", path, err && err.name);
    return json({ error: "internal error" }, 500);
  }
}
