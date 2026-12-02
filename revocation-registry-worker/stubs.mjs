// In-memory stand-ins for the Durable Object binding, and a node loader for
// the canonical core, shared by the node tests, smoke.mjs and fixtures.mjs.
//
// TEST_SEED_B64 is a published test seed for the host revocation.example. It is
// never the live registry's secret.
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { setTimeout as sleep } from "node:timers/promises";
import init, * as core from "@vouch-protocol-official/core-wasm";
import { RevocationRegistry, configureCore } from "./registry.js";

export const TEST_SEED_B64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="; // bytes 0..31
export const TEST_ISSUER_DID = "did:web:revocation.example";

let ready;
export async function loadNodeCore() {
  if (!ready) {
    const require = createRequire(import.meta.url);
    const wasm = readFileSync(require.resolve("@vouch-protocol-official/core-wasm/vouch_core_wasm_bg.wasm"));
    ready = init({ module_or_path: wasm });
  }
  await ready;
  return core;
}

configureCore(loadNodeCore);

const clone = (v) => (v === undefined ? undefined : structuredClone(v));

/**
 * Durable Object storage: get, put (one or many), delete (one or many), list,
 * alarms. With latencyMs, every get and put waits that long first, as a real
 * store does, so a read-then-write race would show.
 */
export class MemoryStorage {
  constructor({ latencyMs = 0 } = {}) {
    this.map = new Map();
    this.alarm = null;
    this.latencyMs = latencyMs;
  }
  async get(key) {
    if (this.latencyMs) await sleep(this.latencyMs);
    return clone(this.map.get(key));
  }
  async put(keyOrEntries, value) {
    if (this.latencyMs) await sleep(this.latencyMs);
    if (typeof keyOrEntries === "string") return void this.map.set(keyOrEntries, clone(value));
    const entries = Object.entries(keyOrEntries);
    if (entries.length > 128) throw new RangeError("put takes at most 128 entries");
    for (const [k, v] of entries) this.map.set(k, clone(v));
  }
  async delete(keys) {
    if (!Array.isArray(keys)) return this.map.delete(keys);
    if (keys.length > 128) throw new RangeError("delete takes at most 128 keys");
    return keys.filter((k) => this.map.delete(k)).length;
  }
  /** Test setup only: write any number of entries. */
  seed(entries) {
    for (const [k, v] of Object.entries(entries)) this.map.set(k, clone(v));
  }
  async list({ prefix = "" } = {}) {
    const keys = [...this.map.keys()].filter((k) => k.startsWith(prefix)).sort();
    return new Map(keys.map((k) => [k, clone(this.map.get(k))]));
  }
  async deleteAll() {
    this.map.clear();
  }
  async getAlarm() {
    return this.alarm;
  }
  async setAlarm(ms) {
    this.alarm = ms;
  }
  async deleteAlarm() {
    this.alarm = null;
  }
}

/** Durable Object state: blockConcurrencyWhile runs one callback at a time. */
export class MemoryState {
  constructor(options) {
    this.storage = new MemoryStorage(options);
    this.queue = Promise.resolve();
  }
  blockConcurrencyWhile(fn) {
    const run = this.queue.then(() => fn());
    this.queue = run.catch(() => {});
    return run;
  }
}

/** A Durable Object namespace: one object per name, reached through fetch. */
export class MemoryNamespace {
  constructor(env, options = {}) {
    this.env = env;
    this.options = options;
    this.objects = new Map();
  }
  idFromName(name) {
    return { name };
  }
  object(name) {
    if (!this.objects.has(name)) this.objects.set(name, new RevocationRegistry(new MemoryState(this.options), this.env));
    return this.objects.get(name);
  }
  get(id) {
    const obj = this.object(id.name);
    return { fetch: (input, init) => obj.fetch(new Request(input, init)) };
  }
}

/** The Worker's environment for the test host; storage options go to every object. */
export function testEnv(overrides = {}, storageOptions = {}) {
  const env = {
    ISSUER_DID: TEST_ISSUER_DID,
    REVOCATION_SEED_B64: TEST_SEED_B64,
    ...overrides,
  };
  if (!("REGISTRY" in overrides)) env.REGISTRY = new MemoryNamespace(env, storageOptions);
  return env;
}

/** A request to the test host. */
export function request(path, { method = "GET", body, ip = "192.0.2.1", headers = {} } = {}) {
  const init = { method, headers: { "cf-connecting-ip": ip, ...headers } };
  if (body !== undefined) {
    init.body = typeof body === "string" ? body : JSON.stringify(body);
    init.headers["content-type"] = "application/json";
  }
  return new Request(`https://revocation.example${path}`, init);
}
